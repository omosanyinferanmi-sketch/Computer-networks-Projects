import argparse
import socket

from scapy.all import BOOTP, DHCP

from .server import MockDhcpServer

_POOL_FULL_RESPONSE = b"MOCK_DHCP_POOL_FULL"
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 6767


class LocalMockDhcpServer:
    """This serves the in-memory DHCP model over localhost UDP only."""

    def __init__(
        self,
        server: MockDhcpServer | None = None,
        host: str = _DEFAULT_HOST,
        port: int = _DEFAULT_PORT,
    ) -> None:
        """This binds the loopback server to a configured port and mock lease server."""
        if host != "127.0.0.1":
            raise ValueError("mock DHCP server must bind to localhost")
        self.server = server or MockDhcpServer()
        self.address = (host, port)

    def handle_datagram(self, payload: bytes) -> bytes | None:
        """This decodes one UDP datagram and returns a DHCP or pool-full response."""
        request = BOOTP(payload)
        if not request.haslayer(DHCP):
            return None

        reply = self.server.handle(request)
        if reply is not None:
            return bytes(reply)

        message_type = self.server._get_option(
            request[DHCP].options,
            "message-type",
        )
        if message_type in (1, "discover"):
            return _POOL_FULL_RESPONSE
        return None

    def serve_forever(self) -> None:
        """This binds the UDP socket and continuously processes incoming datagrams."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            self._bind_socket(sock)
            print(f"Mock DHCP server listening on {self.address[0]}:{self.address[1]}")
            print(f"Address pool: {', '.join(self.server.address_pool)}")
            print(f"Lease duration: {self.server.lease_time} seconds")
            print("This server is localhost-only; press Ctrl+C to stop.")

            while True:
                self.serve_once(sock)

    def _bind_socket(self, sock: socket.socket) -> None:
        """This reserves and binds the configured localhost UDP socket exclusively."""
        exclusive_address_use = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive_address_use is not None:
            sock.setsockopt(
                socket.SOL_SOCKET,
                exclusive_address_use,
                1,
            )
        sock.bind(self.address)

    def serve_once(self, sock: socket.socket) -> None:
        """This receives, handles, and replies to one UDP datagram."""
        payload, client_address = sock.recvfrom(65535)
        response = self.handle_datagram(payload)
        if response is not None:
            sock.sendto(response, client_address)


def main() -> None:
    """This parses command-line settings and starts the localhost mock server."""
    parser = argparse.ArgumentParser(
        description="Run a localhost-only DHCP mock server for the terminal demo."
    )
    parser.add_argument(
        "--pool-start",
        default="192.0.2.10",
        help="first IPv4 address in the inclusive allocation range",
    )
    parser.add_argument(
        "--pool-end",
        default="192.0.2.20",
        help="last IPv4 address in the inclusive allocation range",
    )
    parser.add_argument(
        "--lease-time",
        type=int,
        default=40,
        help="lease duration in seconds (default: 40)",
    )
    parser.add_argument("--port", type=int, default=_DEFAULT_PORT)
    args = parser.parse_args()

    server = LocalMockDhcpServer(
        server=MockDhcpServer(
            lease_time=args.lease_time,
            pool_start=args.pool_start,
            pool_end=args.pool_end,
        ),
        port=args.port,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nMock DHCP server stopped; in-memory leases have been cleared.")
    except OSError as ex:
        raise SystemExit(
            f"Could not start mock DHCP server at {server.address[0]}:"
            f"{server.address[1]}: {ex}. Check whether another instance is running."
        ) from ex


if __name__ == "__main__":
    main()
