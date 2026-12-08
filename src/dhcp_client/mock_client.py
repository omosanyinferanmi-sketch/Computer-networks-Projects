import secrets
import socket
import time
from contextlib import AbstractContextManager

from scapy.all import BOOTP, DHCP, Packet

from .client import DhcpClient, DhcpNakError, UdpDhcpTransport, random_mac
from .packet import DhcpLeaseInfo, PacketValidationErr
from .mock_server import _DEFAULT_HOST, _DEFAULT_PORT, _POOL_FULL_RESPONSE
from .server import MockDhcpServer


class MockPoolExhausted(RuntimeError):
    """This is raised when the localhost mock server has no free address."""


class MockUdpSocket(AbstractContextManager["MockUdpSocket"]):
    """This emulates UDP socket calls while routing payloads to an in-memory server."""

    def __init__(self, server: MockDhcpServer) -> None:
        """This initializes the test socket with an empty simulated response."""
        self.server = server
        self.bound_address: tuple[str, int] | None = None
        self.broadcast_enabled = False
        self.response: bytes | None = None

    def setsockopt(self, level: int, option: int, value: int) -> None:
        """This records socket options, including whether broadcast is enabled."""
        if (level, option, value) == (
            socket.SOL_SOCKET,
            socket.SO_BROADCAST,
            1,
        ):
            self.broadcast_enabled = True

    def settimeout(self, timeout: float | None) -> None:
        """This validates a configured receive timeout."""
        if timeout is not None and timeout <= 0:
            raise ValueError("timeout must be positive")

    def bind(self, address: tuple[str, int]) -> None:
        """This records the address used to bind this simulated socket."""
        self.bound_address = address

    def sendto(self, data: bytes, address: tuple[str, int]) -> int:
        """This validates a DHCP send and routes its payload to the mock server."""
        if self.bound_address != ("0.0.0.0", 68):
            raise OSError("mock client must bind to UDP port 68 before sending")
        if not self.broadcast_enabled:
            raise OSError("mock client must enable SO_BROADCAST before sending")
        if address != ("255.255.255.255", 67):
            raise OSError("mock client must send to DHCP broadcast port 67")

        request = BOOTP(data)
        reply = self.server.handle(request)
        self.response = bytes(reply) if reply is not None else None
        return len(data)

    def recvfrom(self, buffer_size: int) -> tuple[bytes, tuple[str, int]]:
        """This returns the mock server's previous reply or simulates a timeout."""
        if self.response is None:
            raise socket.timeout("mock DHCP server did not reply")
        return self.response[:buffer_size], (self.server.server_id, 67)

    def __enter__(self) -> "MockUdpSocket":
        """This returns this socket as a context-manager resource."""
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        """This performs any cleanup required by the mock socket context."""
        return None


def run_mock_client(
    server: MockDhcpServer | None = None,
    *,
    client_mac: str | None = None,
    xid: int | None = None,
) -> DhcpLeaseInfo:
    """This runs a complete DORA exchange against an in-memory mock server."""
    mock_server = server or MockDhcpServer()
    transport = UdpDhcpTransport(
        socket_factory=lambda _family, _socket_type: MockUdpSocket(mock_server)
    )
    client = DhcpClient(
        transport,
        client_mac or random_mac(),
        xid if xid is not None else secrets.randbits(32),
    )
    return client.acquire_lease()


class LocalMockUdpTransport:
    """This uses localhost UDP to reach a separately running mock-server process."""

    def __init__(
        self,
        server_address: tuple[str, int] = (_DEFAULT_HOST, _DEFAULT_PORT),
    ) -> None:
        """This stores the localhost server address used for UDP exchanges."""
        self.server_address = server_address

    def exchange(self, packet: Packet, timeout: float) -> Packet:
        """This sends one packet to the localhost server and decodes its reply."""
        if not packet.haslayer(BOOTP):
            raise ValueError("DHCP packet must contain a BOOTP layer")

        message_type = self._message_type(packet)
        if message_type in (1, "discover"):
            print("Sending DHCP Discover...")
            print("Waiting for DHCP Offer...")
        elif message_type in (3, "request"):
            print("Sending DHCP Request...")
            print("Waiting for DHCP ACK...")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(bytes(packet[BOOTP]), self.server_address)
            response_data, _address = sock.recvfrom(65535)

        if response_data == _POOL_FULL_RESPONSE:
            raise MockPoolExhausted("All IP addresses are currently in use")
        return BOOTP(response_data)

    @staticmethod
    def _message_type(packet: Packet) -> object | None:
        """This extracts the DHCP message type from a packet."""
        if not packet.haslayer(DHCP):
            return None
        for option in packet[DHCP].options:
            if isinstance(option, tuple) and len(option) == 2:
                if option[0] == "message-type":
                    return option[1]
        return None


def main() -> None:
    """This runs the interactive localhost mock-client terminal demonstration."""
    print("Starting localhost DHCP mock-client demo.")
    print("This connects only to the mock server on this computer.")
    try:
        lease = run_local_client_until_lease()
    except (TimeoutError, DhcpNakError, PacketValidationErr, OSError) as ex:
        print(f"Mock DHCP exchange failed: {ex}")
        raise SystemExit(1) from ex

    print("Mock DHCP lease received (not applied to this computer):")
    print(f"  Address: {lease.address}")
    print(f"  Server: {lease.server_id}")
    print(f"  Lease time: {lease.lease_time}")


def run_local_client_until_lease(
    server_address: tuple[str, int] = (_DEFAULT_HOST, _DEFAULT_PORT),
    *,
    client_mac: str | None = None,
    timeout: float = 2,
    retry_interval: float = 1,
    sleep=time.sleep,
) -> DhcpLeaseInfo:
    """This retries DORA until the localhost server has an address available."""
    if retry_interval <= 0:
        raise ValueError("retry_interval must be positive")

    client_mac = client_mac or random_mac()
    waiting_for_pool = False
    while True:
        client = DhcpClient(
            LocalMockUdpTransport(server_address),
            client_mac,
            secrets.randbits(32),
            timeout=timeout,
        )
        try:
            return client.acquire_lease()
        except MockPoolExhausted:
            if not waiting_for_pool:
                print("All IP addresses are currently in use.")
                print("Waiting for a lease to expire; retrying...")
                waiting_for_pool = True
            sleep(retry_interval)


if __name__ == "__main__":
    main()
