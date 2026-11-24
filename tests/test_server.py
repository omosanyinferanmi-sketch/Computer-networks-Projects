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


class MockDhcpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = MockDhcpServer()

    def test_mock_server_completes_dora_with_client(self):
        client = DhcpClient(InMemoryTransport(self.server), CLIENT_MAC, XID)

        lease = client.acquire_lease()

        self.assertEqual(lease.address, "192.0.2.10")
        self.assertEqual(lease.server_id, "192.0.2.1")
        self.assertEqual(lease.lease_time, 3600)
        self.assertEqual(client.state.name, DhcpState.BOUND.name)

    def test_discover_receives_matching_offer(self):
        discover = create_discover_packet(CLIENT_MAC, XID)

        offer = self.server.handle(discover)

        self.assertIsNotNone(offer)
        self.assertEqual(offer[BOOTP].op, 2)
        self.assertEqual(offer[BOOTP].xid, XID)
        self.assertEqual(offer[BOOTP].yiaddr, "192.0.2.10")
        self.assertEqual(offer[DHCP].options[0], ("message-type", 2))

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


if __name__ == "__main__":
    unittest.main()
