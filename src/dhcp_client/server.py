from scapy.all import BOOTP, DHCP, Packet


class MockDhcpServer:
    """Generate DHCP replies in memory for offline client tests."""

    def __init__(
        self,
        server_id: str = "192.0.2.1",
        offered_address: str = "192.0.2.10",
        lease_time: int = 3600,
    ) -> None:
        self.server_id = server_id
        self.offered_address = offered_address
        self.lease_time = lease_time

    def handle(self, packet: Packet) -> Packet | None:
        if not packet.haslayer(BOOTP) or not packet.haslayer(DHCP):
            return None

        request = packet[BOOTP]
        if request.op != 1 or request.htype != 1 or request.hlen != 6:
            return None

        message_type = self._get_option(packet[DHCP].options, "message-type")
        if message_type == "discover":
            message_type = 1
        elif message_type == "request":
            message_type = 3
        if message_type == 1:
            return self._reply(request, 2, self.offered_address)
        if message_type == 3:
            return self._handle_request(request, packet[DHCP].options)
        return None

    def _handle_request(self, request: Packet, options: list) -> Packet:
        requested_address = self._get_option(options, "requested_addr")
        requested_server = self._get_option(options, "server_id")
        if (
            requested_address != self.offered_address
            or requested_server != self.server_id
        ):
            return self._reply(request, 6, "0.0.0.0", include_lease=False)
        return self._reply(request, 5, self.offered_address)

    def _reply(
        self,
        request: Packet,
        message_type: int,
        address: str,
        *,
        include_lease: bool = True,
    ) -> Packet:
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
        for option in options:
            if isinstance(option, tuple) and len(option) == 2 and option[0] == name:
                return option[1]
        return None
