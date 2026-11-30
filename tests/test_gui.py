import unittest

from dhcp_client.client import DhcpClient
from dhcp_client.gui import DhcpPoolExhausted, InMemoryDhcpTransport
from dhcp_client.server import MockDhcpServer


class DhcpPoolGuiLogicTests(unittest.TestCase):
    def test_clients_receive_distinct_addresses_and_server_tracks_leases(self):
        server = MockDhcpServer(
            address_pool=("192.0.2.40", "192.0.2.41"),
            lease_time=40,
        )
        transport = InMemoryDhcpTransport(server)

        first_lease = DhcpClient(
            transport,
            "02:00:00:00:00:40",
            40,
        ).acquire_lease()
        second_lease = DhcpClient(
            transport,
            "02:00:00:00:00:41",
            41,
        ).acquire_lease()

        self.assertEqual(first_lease.address, "192.0.2.40")
        self.assertEqual(second_lease.address, "192.0.2.41")
        active = server.active_leases()
        self.assertEqual(
            [(lease.client_mac, lease.address) for lease in active],
            [
                ("02:00:00:00:00:40", "192.0.2.40"),
                ("02:00:00:00:00:41", "192.0.2.41"),
            ],
        )

    def test_transport_reports_pool_exhaustion(self):
        server = MockDhcpServer(address_pool=("192.0.2.50",))
        transport = InMemoryDhcpTransport(server)
        DhcpClient(transport, "02:00:00:00:00:50", 50).acquire_lease()

        with self.assertRaisesRegex(DhcpPoolExhausted, "in use"):
            DhcpClient(transport, "02:00:00:00:00:51", 51).acquire_lease()


if __name__ == "__main__":
    unittest.main()
