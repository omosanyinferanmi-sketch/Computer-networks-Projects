import io
import socket
import threading
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from dhcp_client.client import DhcpClient
from dhcp_client.mock_client import (
    LocalMockUdpTransport,
    MockPoolExhausted,
    main,
    run_mock_client,
    run_local_client_until_lease,
)
from dhcp_client.mock_server import LocalMockDhcpServer, _POOL_FULL_RESPONSE
from dhcp_client.packet import create_discover_packet
from dhcp_client.server import MockDhcpServer


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MockClientTests(unittest.TestCase):
    def test_mock_client_completes_dora_without_creating_real_socket(self):
        with patch("dhcp_client.client.socket.socket") as create_socket:
            lease = run_mock_client(
                MockDhcpServer(address_pool=("192.0.2.21",)),
                client_mac="02:00:00:00:00:21",
                xid=21,
            )

        create_socket.assert_not_called()
        self.assertEqual(lease.address, "192.0.2.21")
        self.assertEqual(lease.server_id, "192.0.2.1")
        self.assertEqual(lease.lease_time, 30)

    def test_localhost_udp_client_completes_dora_with_persistent_server(self):
        server = MockDhcpServer(
            address_pool=("192.0.2.21", "192.0.2.22", "192.0.2.23")
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_socket:
            server_socket.bind(("127.0.0.1", 0))
            server_socket.settimeout(2)
            host, port = server_socket.getsockname()
            local_server = LocalMockDhcpServer(server, host, port)

            def serve_dora() -> None:
                for _ in range(4):
                    local_server.serve_once(server_socket)

            server_thread = threading.Thread(
                target=serve_dora,
            )
            server_thread.start()
            first_lease = DhcpClient(
                LocalMockUdpTransport((host, port)),
                "02:00:00:00:00:21",
                21,
                timeout=2,
            ).acquire_lease()
            second_lease = DhcpClient(
                LocalMockUdpTransport((host, port)),
                "02:00:00:00:00:22",
                22,
                timeout=2,
            ).acquire_lease()
            server_thread.join(timeout=2)

        self.assertFalse(server_thread.is_alive())
        self.assertEqual(first_lease.address, "192.0.2.21")
        self.assertEqual(second_lease.address, "192.0.2.22")

    def test_server_socket_uses_exclusive_address_option_when_available(self):
        server = LocalMockDhcpServer(port=6767)
        with patch("dhcp_client.mock_server.socket.socket") as socket_factory:
            sock = socket_factory.return_value.__enter__.return_value
            with self.assertRaises(KeyboardInterrupt):
                with patch.object(server, "serve_once", side_effect=KeyboardInterrupt):
                    server.serve_forever()

        exclusive_address_use = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive_address_use is not None:
            sock.setsockopt.assert_called_once_with(
                socket.SOL_SOCKET,
                exclusive_address_use,
                1,
            )
        sock.bind.assert_called_once_with(("127.0.0.1", 6767))

    def test_localhost_transport_reports_pool_exhaustion(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_socket:
            server_socket.bind(("127.0.0.1", 0))
            server_socket.settimeout(2)
            host, port = server_socket.getsockname()
            def send_pool_full() -> None:
                _payload, client_address = server_socket.recvfrom(65535)
                server_socket.sendto(_POOL_FULL_RESPONSE, client_address)

            server_thread = threading.Thread(target=send_pool_full)
            server_thread.start()
            transport = LocalMockUdpTransport((host, port))

            with self.assertRaisesRegex(MockPoolExhausted, "currently in use"):
                transport.exchange(
                    create_discover_packet("02:00:00:00:00:22", 22),
                    timeout=2,
                )
            server_thread.join(timeout=2)

        self.assertFalse(server_thread.is_alive())

    def test_client_waits_for_expired_lease_then_gets_address(self):
        clock = FakeClock()
        server = MockDhcpServer(
            address_pool=("192.0.2.31",),
            lease_time=10,
            clock=clock,
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_socket:
            server_socket.bind(("127.0.0.1", 0))
            server_socket.settimeout(0.05)
            host, port = server_socket.getsockname()
            local_server = LocalMockDhcpServer(server, host, port)
            stop_server = threading.Event()

            def serve_until_stopped() -> None:
                while not stop_server.is_set():
                    try:
                        local_server.serve_once(server_socket)
                    except socket.timeout:
                        continue

            server_thread = threading.Thread(target=serve_until_stopped)
            server_thread.start()
            try:
                first = DhcpClient(
                    LocalMockUdpTransport((host, port)),
                    "02:00:00:00:00:31",
                    31,
                    timeout=1,
                ).acquire_lease()
                self.assertEqual(first.address, "192.0.2.31")

                output = io.StringIO()
                with redirect_stdout(output):
                    second = run_local_client_until_lease(
                        (host, port),
                        client_mac="02:00:00:00:00:32",
                        timeout=1,
                        retry_interval=1,
                        sleep=clock.advance,
                    )
            finally:
                stop_server.set()
                server_thread.join(timeout=2)

        self.assertFalse(server_thread.is_alive())
        self.assertEqual(second.address, "192.0.2.31")
        self.assertIn("All IP addresses are currently in use", output.getvalue())

    def test_terminal_entry_point_reports_missing_server(self):
        output = io.StringIO()

        with patch(
            "dhcp_client.mock_client.LocalMockUdpTransport.exchange",
            side_effect=OSError("test server unavailable"),
        ):
            with redirect_stdout(output):
                with self.assertRaises(SystemExit) as exit_error:
                    main()

        self.assertIn("connects only to the mock server", output.getvalue())
        self.assertEqual(exit_error.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
