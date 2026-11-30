import unittest

from scapy.all import BOOTP, DHCP, Packet

from dhcp_client.client import DhcpClient, DhcpState
from dhcp_client.packet import create_discover_packet, create_request_packet
from dhcp_client.server import MockDhcpServer


CLIENT_MAC = "02:00:00:00:00:01"
XID = 1234


class InMemoryTransport:
    def __init__(self, server: MockDhcpServer) -> None:
        self.server = server

    def exchange(self, packet: Packet, timeout: float) -> Packet | None:
        return self.server.handle(packet)


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MockDhcpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = MockDhcpServer()

    def test_mock_server_completes_dora_with_client(self):
        client = DhcpClient(InMemoryTransport(self.server), CLIENT_MAC, XID)

        lease = client.acquire_lease()

        self.assertEqual(lease.address, "192.0.2.10")
        self.assertEqual(lease.server_id, "192.0.2.1")
        self.assertEqual(lease.lease_time, self.server.lease_time)
        self.assertEqual(client.state.name, DhcpState.BOUND.name)

    def test_discover_receives_matching_offer(self):
        discover = create_discover_packet(CLIENT_MAC, XID)

        offer = self.server.handle(discover)

        self.assertIsNotNone(offer)
        self.assertEqual(offer[BOOTP].op, 2)
        self.assertEqual(offer[BOOTP].xid, XID)
        self.assertEqual(offer[BOOTP].yiaddr, "192.0.2.10")
        self.assertEqual(offer[DHCP].options[0], ("message-type", 2))

    def test_default_pool_includes_both_range_endpoints(self):
        self.assertEqual(self.server.address_pool[0], "192.0.2.10")
        self.assertEqual(self.server.address_pool[-1], "192.0.2.20")
        self.assertEqual(len(self.server.address_pool), 11)

    def test_pool_range_allocates_sequentially_through_last_address(self):
        server = MockDhcpServer(
            pool_start="192.0.2.18",
            pool_end="192.0.2.20",
        )
        offers = [
            server.handle(create_discover_packet(
                f"02:00:00:00:00:{suffix:02x}",
                XID + suffix,
            ))
            for suffix in (1, 2, 3)
        ]

        self.assertEqual(
            [offer[BOOTP].yiaddr for offer in offers],
            ["192.0.2.18", "192.0.2.19", "192.0.2.20"],
        )

    def test_reversed_pool_range_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "pool_start"):
            MockDhcpServer(
                pool_start="192.0.2.20",
                pool_end="192.0.2.10",
            )

    def test_request_for_unoffered_address_receives_nak(self):
        request = create_request_packet(
            CLIENT_MAC,
            XID,
            requested_ip="192.0.2.99",
            server_id="192.0.2.1",
        )

        response = self.server.handle(request)

        self.assertIsNotNone(response)
        self.assertEqual(response[DHCP].options[0], ("message-type", 6))

    def test_unrelated_packet_is_ignored(self):
        packet = BOOTP(op=1, xid=XID)

        self.assertIsNone(self.server.handle(packet))

    def test_server_allocates_different_addresses_to_different_clients(self):
        first_offer = self.server.handle(
            create_discover_packet(CLIENT_MAC, XID)
        )
        second_offer = self.server.handle(
            create_discover_packet("02:00:00:00:00:02", XID + 1)
        )

        self.assertEqual(first_offer[BOOTP].yiaddr, "192.0.2.10")
        self.assertEqual(second_offer[BOOTP].yiaddr, "192.0.2.11")

    def test_server_reuses_existing_client_lease(self):
        client = DhcpClient(InMemoryTransport(self.server), CLIENT_MAC, XID)
        first_lease = client.acquire_lease()

        offer = self.server.handle(
            create_discover_packet(CLIENT_MAC, XID + 1)
        )

        self.assertEqual(offer[BOOTP].yiaddr, first_lease.address)

    def test_pool_exhaustion_returns_no_offer(self):
        server = MockDhcpServer(address_pool=("192.0.2.10",))

        first_offer = server.handle(create_discover_packet(CLIENT_MAC, XID))
        second_offer = server.handle(
            create_discover_packet("02:00:00:00:00:02", XID + 1)
        )

        self.assertIsNotNone(first_offer)
        self.assertIsNone(second_offer)

    def test_expired_lease_returns_address_to_pool(self):
        clock = FakeClock()
        server = MockDhcpServer(
            address_pool=("192.0.2.10",),
            lease_time=30,
            clock=clock,
        )
        client = DhcpClient(InMemoryTransport(server), CLIENT_MAC, XID)
        client.acquire_lease()

        clock.advance(31)
        offer = server.handle(
            create_discover_packet("02:00:00:00:00:02", XID + 1)
        )

        self.assertIsNotNone(offer)
        self.assertEqual(offer[BOOTP].yiaddr, "192.0.2.10")

    def test_expired_offer_returns_address_to_pool(self):
        clock = FakeClock()
        server = MockDhcpServer(
            address_pool=("192.0.2.10",),
            offer_timeout=5,
            clock=clock,
        )
        first_offer = server.handle(create_discover_packet(CLIENT_MAC, XID))
        self.assertIsNotNone(first_offer)

        clock.advance(6)
        second_offer = server.handle(
            create_discover_packet("02:00:00:00:00:02", XID + 1)
        )

        self.assertIsNotNone(second_offer)
        self.assertEqual(second_offer[BOOTP].yiaddr, "192.0.2.10")


if __name__ == "__main__":
    unittest.main()
