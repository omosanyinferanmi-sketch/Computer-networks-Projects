import secrets
import tkinter as tk
from tkinter import ttk

from scapy.all import BOOTP, DHCP, Packet

from .client import DhcpClient, DhcpNakError, random_mac
from .packet import PacketValidationErr
from .server import MockDhcpServer


class DhcpPoolExhausted(RuntimeError):
    """This indicates that the simulated address pool has no free addresses."""


class InMemoryDhcpTransport:
    """This routes DHCP packets directly through the in-memory mock server."""

    def __init__(self, server: MockDhcpServer) -> None:
        """This connects the transport to a specific mock server instance."""
        self.server = server

    def exchange(self, packet: Packet, timeout: float) -> Packet | None:
        """This submits one packet and reports the GUI-specific pool exhaustion case."""
        reply = self.server.handle(packet)
        if reply is None and self._message_type(packet) in (1, "discover"):
            raise DhcpPoolExhausted("All addresses are in use.")
        return reply

    @staticmethod
    def _message_type(packet: Packet) -> object | None:
        """This extracts the DHCP message type from a packet's option list."""
        if not packet.haslayer(DHCP):
            return None
        for option in packet[DHCP].options:
            if isinstance(option, tuple) and len(option) == 2:
                if option[0] == "message-type":
                    return option[1]
        return None


class DhcpPoolWindow:
    """This displays the address pool and active leases in a Tkinter window."""

    def __init__(
        self,
        root: tk.Tk,
        server: MockDhcpServer | None = None,
    ) -> None:
        """This initializes the GUI state, widgets, server, and refresh schedule."""
        self.root = root
        self.server = server or MockDhcpServer()
        self.root.title("DHCP Client Simulator")
        self.root.geometry("760x500")
        self.root.minsize(640, 420)

        self.status_var = tk.StringVar(
            value="Ready. Request a lease."
        )
        self._build_widgets()
        self.refresh()
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    def _build_widgets(self) -> None:
        """This creates the pool table, lease table, controls, and status labels."""
        container = ttk.Frame(self.root, padding=20)
        container.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            container,
            text="DHCP Simulation",
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor=tk.W)
        ttk.Label(
            container,
            text=(
                "In-memory DORA simulation. Leases last "
                f"{self.server.lease_time} seconds and reset when this window closes."
            ),
            wraplength=700,
        ).pack(anchor=tk.W, pady=(4, 18))

        content = ttk.Frame(container)
        content.pack(fill=tk.BOTH, expand=True)
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(1, weight=1)

        ttk.Label(content, text="Address pool", font=("Segoe UI", 11, "bold")).grid(
            row=0, column=0, sticky=tk.W, padx=(0, 16), pady=(0, 8)
        )
        ttk.Label(content, text="Active leases", font=("Segoe UI", 11, "bold")).grid(
            row=0, column=1, sticky=tk.W, pady=(0, 8)
        )

        self.pool_tree = ttk.Treeview(
            content,
            columns=("status",),
            show="headings",
            height=12,
        )
        self.pool_tree.heading("status", text="Address / status")
        self.pool_tree.column("status", anchor=tk.W, width=190)
        self.pool_tree.grid(row=1, column=0, sticky="nsew", padx=(0, 16))

        self.lease_tree = ttk.Treeview(
            content,
            columns=("client", "address", "remaining"),
            show="headings",
            height=12,
        )
        self.lease_tree.heading("client", text="Client MAC")
        self.lease_tree.heading("address", text="Assigned IP")
        self.lease_tree.heading("remaining", text="Remaining")
        self.lease_tree.column("client", anchor=tk.W, width=170)
        self.lease_tree.column("address", anchor=tk.W, width=120)
        self.lease_tree.column("remaining", anchor=tk.CENTER, width=105)
        self.lease_tree.grid(row=1, column=1, sticky="nsew")

        actions = ttk.Frame(container)
        actions.pack(fill=tk.X, pady=(16, 8))
        self.request_button = ttk.Button(
            actions,
            text="Request lease",
            command=self.request_lease,
        )
        self.request_button.pack(side=tk.LEFT)
        ttk.Button(actions, text="Refresh", command=self.refresh).pack(
            side=tk.LEFT, padx=(8, 0)
        )

        ttk.Label(
            container,
            textvariable=self.status_var,
            wraplength=700,
        ).pack(anchor=tk.W, pady=(4, 0))
        ttk.Label(
            container,
            text="Simulation only — no DHCP traffic is sent and no host settings change.",
            foreground="#555555",
        ).pack(anchor=tk.W, pady=(12, 0))

    def request_lease(self) -> None:
        """This starts a DORA exchange for a new simulated client and updates status."""
        self.request_button.state(["disabled"])
        self.status_var.set("Running Discover → Offer → Request → ACK...")
        self.root.update_idletasks()
        try:
            client = DhcpClient(
                InMemoryDhcpTransport(self.server),
                random_mac(),
                secrets.randbits(32),
            )
            lease = client.acquire_lease()
        except DhcpPoolExhausted as ex:
            self.status_var.set(str(ex))
        except (TimeoutError, DhcpNakError, PacketValidationErr) as ex:
            self.status_var.set(f"DHCP simulation failed: {ex}")
        else:
            self.status_var.set(
                f"Lease assigned: {lease.address} for {lease.lease_time} seconds."
            )
        finally:
            self.request_button.state(["!disabled"])
            self.refresh()

    def refresh(self) -> None:
        """This refreshes pool availability and active lease information."""
        leases = self.server.active_leases()
        leases_by_address = {lease.address: lease for lease in leases}

        for item in self.pool_tree.get_children():
            self.pool_tree.delete(item)
        for address in self.server.address_pool:
            record = leases_by_address.get(address)
            if record is None:
                label = f"{address}    Available"
            else:
                label = f"{address}    Leased"
            self.pool_tree.insert("", tk.END, values=(label,))

        for item in self.lease_tree.get_children():
            self.lease_tree.delete(item)
        for lease in leases:
            self.lease_tree.insert(
                "",
                tk.END,
                values=(
                    lease.client_mac,
                    lease.address,
                    f"{lease.seconds_remaining} sec",
                ),
            )

        self.root.after(1000, self.refresh)

    def close(self) -> None:
        """This closes the Tkinter window and releases the GUI resources."""
        self.root.destroy()


def main() -> None:
    """This creates and runs the DHCP pool desktop application."""
    root = tk.Tk()
    DhcpPoolWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
