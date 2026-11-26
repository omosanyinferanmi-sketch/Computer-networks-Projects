import secrets
import socket
from enum import Enum, auto
from types import TracebackType
from typing import Callable, Protocol

from scapy.all import BOOTP, DHCP, Packet, UDP

from .packet import (
    DhcpLeaseInfo,
    PacketValidationErr,
    create_discover_packet,
    create_request_packet,
    is_nak,
    parse_ack,
    parse_offer,
)

# This func. generates a random MAC address for the client
def random_mac() -> str:
    mac = bytearray(secrets.token_bytes(6))
    mac[0] = (mac[0] & 0xFE) | 0x02
    return ":".join(f"{part:02x}" for part in mac)

#This defines the interface of the transport layer for the client side.
class DhcpTransport(Protocol):
    def exchange(self, packet: Packet, timeout: float) -> Packet | None:
        """Send one DHCP message and wait for its response."""


class DatagramSocket(Protocol):
    def setsockopt(self, level: int, option: int, value: int) -> None: ...

    def settimeout(self, timeout: float | None) -> None: ...

    def bind(self, address: tuple[str, int]) -> None: ...

    def sendto(self, data: bytes, address: tuple[str, int]) -> int: ...

    def recvfrom(self, buffer_size: int) -> tuple[bytes, tuple[str, int]]: ...

    def __enter__(self) -> "DatagramSocket": ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...


class UdpDhcpTransport:
    """Send and receive DHCP payloads over UDP sockets."""

    def __init__(
        self,
        socket_factory: Callable[[int, int], DatagramSocket] | None = None,
    ) -> None:
        self.socket_factory = socket_factory or socket.socket

    def exchange(self, packet: Packet, timeout: float) -> Packet | None:
        if not packet.haslayer(BOOTP) or not packet.haslayer(DHCP):
            raise ValueError("DHCP packet must contain BOOTP and DHCP layers")
        if not packet.haslayer(UDP):
            raise ValueError("DHCP packet must contain a UDP layer")
        if packet[UDP].sport != 68 or packet[UDP].dport != 67:
            raise ValueError("DHCP packet must use UDP source port 68 and destination port 67")
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        payload = bytes(packet[BOOTP])
        with self.socket_factory(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(timeout)
            sock.bind(("0.0.0.0", 68))
            sock.sendto(payload, ("255.255.255.255", 67))

            try:
                response_data, _address = sock.recvfrom(65535)
            except socket.timeout:
                return None

        return BOOTP(response_data)


class DhcpState(Enum):
    INIT = auto()
    SELECTING = auto()
    REQUESTING = auto()
    BOUND = auto()
    FAILED = auto()


class DhcpNakError(RuntimeError):
    """Raised when the DHCP server rejects the requested address."""


class DhcpClient:
    def __init__(
        self,
        transport: DhcpTransport,
        client_mac: str,
        xid: int,
        timeout: float = 5,
    ) -> None:
        self.transport = transport
        self.client_mac = client_mac
        self.xid = xid
        self.timeout = timeout
        self.state = DhcpState.INIT

    # This method implements the DHCP exchange to acquire a lease. -> The lease is a temporary IP address tied to the device on the network which allows for reuseable addresses
    def acquire_lease(self) -> DhcpLeaseInfo:
        if self.state is not DhcpState.INIT:
            raise RuntimeError("DHCP exchange can only be started once")

        try: 
            self.state = DhcpState.SELECTING
            discover = create_discover_packet(self.client_mac, self.xid)
            offer_packet = self.transport.exchange(discover, self.timeout)
            if offer_packet is None:
                raise TimeoutError("Timed out waiting for DHCP Offer")

            offer = parse_offer(
                offer_packet,
                expected_xid=self.xid,
                expected_mac=self.client_mac,
            )

            self.state = DhcpState.REQUESTING
            request = create_request_packet(
                self.client_mac,
                self.xid,
                requested_ip=offer.address,
                server_id=offer.server_id,
            )
            ack_packet = self.transport.exchange(request, self.timeout)
            if ack_packet is None:
                raise TimeoutError("Timed out waiting for DHCP ACK")

            if is_nak(
                ack_packet,
                expected_xid=self.xid,
                expected_mac=self.client_mac,
            ):
                raise DhcpNakError("DHCP server sent a NAK")

            lease = parse_ack(
                ack_packet,
                expected_xid=self.xid,
                expected_mac=self.client_mac,
            )
            if (lease.address, lease.server_id) != (offer.address, offer.server_id):
                raise PacketValidationErr("ACK does not match the selected Offer")

            self.state = DhcpState.BOUND
            return lease
        finally:
            if self.state is not DhcpState.BOUND:
                self.state = DhcpState.FAILED


def send_discover(packet: Packet, timeout: float = 5) -> Packet | None:
    return UdpDhcpTransport().exchange(packet, timeout)


def main() -> None:
    client_mac = random_mac()
    xid = secrets.randbits(32)
    client = DhcpClient(UdpDhcpTransport(), client_mac, xid)

    print(f"Starting simulator with MAC address: {client_mac}")

    while True:
        print("Sending DHCP Discover...")
        print("Waiting for DHCP Offer...")

        try:
            lease = client.acquire_lease()
        except (TimeoutError, DhcpNakError, PacketValidationErr) as ex:
            print(f"DHCP exchange failed: {ex}")
            raise SystemExit(1) from ex

        print("DHCP lease received (not applied to this computer):")
        print(f"  Address: {lease.address}")
        print(f"  Server: {lease.server_id}")
        print(f"  Lease time: {lease.lease_time}")


if __name__ == "__main__":
    main()
