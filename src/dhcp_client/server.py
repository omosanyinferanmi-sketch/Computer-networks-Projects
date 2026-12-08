import time
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Callable

from scapy.all import BOOTP, DHCP, Packet


@dataclass(frozen=True)
class _Offer:
    """This tracks a temporarily reserved address and its offer expiry time."""

    address: str
    expires_at: float


@dataclass(frozen=True)
class _Lease:
    """This tracks an active address lease and its expiry time."""

    address: str
    expires_at: float


@dataclass(frozen=True)
class DhcpLeaseRecord:
    """This describes an active lease for display in the GUI or terminal."""

    client_mac: str
    address: str
    seconds_remaining: int


class MockDhcpServer:
    """This manages a temporary DHCP address range and leases in memory."""

    def __init__(
        self,
        server_id: str = "192.0.2.1",
        address_pool: tuple[str, ...] | None = None,
        lease_time: int = 40,
        offer_timeout: float = 60,
        clock: Callable[[], float] = time.monotonic,
        pool_start: str = "192.0.2.10",
        pool_end: str = "192.0.2.20",
    ) -> None:
        """This configures an address pool, lease timing, and record storage."""
        self.server_id = str(IPv4Address(server_id))
        if lease_time <= 0:
            raise ValueError("lease_time must be positive")
        if offer_timeout <= 0:
            raise ValueError("offer_timeout must be positive")

        if address_pool is None:
            first_address = IPv4Address(pool_start)
            last_address = IPv4Address(pool_end)
            if first_address > last_address:
                raise ValueError("pool_start must not be greater than pool_end")
            pool_size = int(last_address) - int(first_address) + 1
            if pool_size > 65536:
                raise ValueError("address range must not contain more than 65536 addresses")
            normalized_pool = tuple(
                str(IPv4Address(address))
                for address in range(int(first_address), int(last_address) + 1)
            )
        else:
            if not address_pool:
                raise ValueError("address_pool must contain at least one address")
            normalized_pool = tuple(str(IPv4Address(address)) for address in address_pool)

        if len(set(normalized_pool)) != len(normalized_pool):
            raise ValueError("address_pool must not contain duplicate addresses")
        if self.server_id in normalized_pool:
            raise ValueError("address_pool must not contain the server identifier")
        if any(
            IPv4Address(address).is_unspecified
            or IPv4Address(address).is_multicast
            or IPv4Address(address) == IPv4Address("255.255.255.255")
            for address in normalized_pool
        ):
            raise ValueError("address_pool contains an unusable IPv4 address")

        self.address_pool = normalized_pool
        self.lease_time = lease_time
        self.offer_timeout = offer_timeout
        self._clock = clock
        self._offers: dict[tuple[bytes, int], _Offer] = {}
        self._leases: dict[bytes, _Lease] = {}

    def active_leases(self) -> tuple[DhcpLeaseRecord, ...]:
        """This expires old records and returns current leases with remaining time."""
        now = self._clock()
        self._expire_records(now)
        records = (
            DhcpLeaseRecord(
                client_mac=":".join(f"{part:02x}" for part in client_mac),
                address=lease.address,
                seconds_remaining=max(0, int(lease.expires_at - now + 0.999)),
            )
            for client_mac, lease in self._leases.items()
        )
        return tuple(sorted(records, key=lambda lease: lease.address))

    def handle(self, packet: Packet) -> Packet | None:
        """This processes Discover or Request packets and returns a simulated reply."""
        if not packet.haslayer(BOOTP) or not packet.haslayer(DHCP):
            return None

        request = packet[BOOTP]
        if request.op != 1 or request.htype != 1 or request.hlen != 6:
            return None

        now = self._clock()
        self._expire_records(now)
        client_mac = bytes(request.chaddr)[:6]
        transaction_id = request.xid

        message_type = self._get_option(packet[DHCP].options, "message-type")
        if message_type == "discover":
            message_type = 1
        elif message_type == "request":
            message_type = 3

        if message_type == 1:
            return self._handle_discover(request, client_mac, transaction_id, now)
        if message_type == 3:
            return self._handle_request(
                request,
                packet[DHCP].options,
                client_mac,
                transaction_id,
                now,
            )
        return None

    def _handle_discover(
        self,
        request: Packet,
        client_mac: bytes,
        transaction_id: int,
        now: float,
    ) -> Packet | None:
        """This creates an Offer using an existing lease or a free pooled address."""
        self._remove_offers_for_client(client_mac)

        lease = self._leases.get(client_mac)
        if lease is not None:
            address = lease.address
        else:
            reserved = {
                offer.address
                for offer in self._offers.values()
            }
            leased = {active.address for active in self._leases.values()}
            address = next(
                (
                    candidate
                    for candidate in self.address_pool
                    if candidate not in reserved and candidate not in leased
                ),
                None,
            )

        if address is None:
            return None

        self._offers[(client_mac, transaction_id)] = _Offer(
            address=address,
            expires_at=now + self.offer_timeout,
        )
        return self._reply(request, 2, address)

    def _handle_request(
        self,
        request: Packet,
        options: list,
        client_mac: bytes,
        transaction_id: int,
        now: float,
    ) -> Packet:
        """This accepts a valid Request as a lease or returns a NAK response."""
        requested_address = self._get_option(options, "requested_addr")
        requested_server = self._get_option(options, "server_id")
        offer = self._offers.get((client_mac, transaction_id))
        lease = self._leases.get(client_mac)

        matches_offer = offer is not None and offer.address == requested_address
        matches_lease = lease is not None and lease.address == requested_address
        if requested_server != self.server_id or not (matches_offer or matches_lease):
            return self._reply(request, 6, "0.0.0.0", include_lease=False)

        self._remove_offers_for_client(client_mac)
        self._leases[client_mac] = _Lease(
            address=requested_address,
            expires_at=now + self.lease_time,
        )
        return self._reply(request, 5, requested_address)

    def _expire_records(self, now: float) -> None:
        """This removes offers and leases whose expiry times have passed."""
        self._offers = {
            key: offer
            for key, offer in self._offers.items()
            if offer.expires_at > now
        }
        self._leases = {
            client_mac: lease
            for client_mac, lease in self._leases.items()
            if lease.expires_at > now
        }

    def _remove_offers_for_client(self, client_mac: bytes) -> None:
        """This discards pending offers associated with one client."""
        self._offers = {
            key: offer
            for key, offer in self._offers.items()
            if key[0] != client_mac
        }

    def _reply(
        self,
        request: Packet,
        message_type: int,
        address: str,
        *,
        include_lease: bool = True,
    ) -> Packet:
        """This builds a BOOTP/DHCP Offer, ACK, or NAK reply."""
        options: list = [
            ("message-type", message_type),
            ("server_id", self.server_id),
        ]
        if include_lease:
            options.append(("lease_time", self.lease_time))
        options.append("end")

        return (
            BOOTP(
                op=2,
                htype=1,
                hlen=6,
                xid=request.xid,
                yiaddr=address,
                chaddr=bytes(request.chaddr)[:6],
            )
            / DHCP(options=options)
        )

    @staticmethod
    def _get_option(options: list, name: str) -> object | None:
        """This reads a named DHCP option from an option list."""
        for option in options:
            if isinstance(option, tuple) and len(option) == 2 and option[0] == name:
                return option[1]
        return None
