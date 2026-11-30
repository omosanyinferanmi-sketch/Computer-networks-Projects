# DHCP Client MVP: Setup and Demo

This project demonstrates DHCP lease negotiation with a mock server. Live
network access, DHCP broadcasts, and `SOCK_RAW` are not required.

## 1. Set up Python

From the project root in PowerShell:

```powershell
py --version
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

## 2. Run the tests

```powershell
python -m unittest discover -s tests -v
```

Tests use fake transports, the in-memory server, and localhost UDP. They do not
send DHCP traffic to a physical network.

## 3. Run the terminal mock demo

Open two PowerShell terminals in the project root. Start the server in the
first terminal and leave it running:

```powershell
python -m dhcp_client.mock_server --lease-time 40 --pool-start 192.0.2.10 --pool-end 192.0.2.20
```

The range endpoints are inclusive, giving the mock server 11 addresses to
assign. Change the start or end options to configure a different range.

Run a client in the second terminal:

```powershell
python -m dhcp_client.mock_client
```

Each client run uses a generated MAC address. The single running server holds
leases in memory and allocates different pool addresses to different clients.
If the pool is full, a client waits and retries until a lease expires. Stop
the server with Ctrl+C; its lease records are cleared.

The terminal server is bound to `127.0.0.1`. It does not provide DHCP to other
devices on the network.

## 4. Run the desktop GUI

```powershell
python -m dhcp_client.gui
```

Use **Request lease** to simulate Discover → Offer → Request → ACK. The GUI
shows available addresses and active leases with client MAC, assigned IP, and
remaining lease time. Its server is in memory and resets when the window
closes.

## 5. Scope and safety

- The GUI uses the in-memory mock server; it opens no network socket.
- The terminal mock demo uses localhost UDP only.
- Neither demo changes the host IP address, routes, or DNS configuration.
- Wireshark on a physical adapter will not see a DHCP broadcast from these
  demos. Loopback UDP capture, if used, is optional and is not an MVP criterion.
- The live broadcast transport in `client.py` and any `SOCK_RAW` work are
  outside the revised project requirements; do not use that entry point for
  the MVP demo.

## 6. MVP completion check

- [x] All tests pass.
- [x] The terminal mock server/client complete DORA and allocate from the pool.
- [x] The GUI requests a lease and displays updated pool/lease state.
- [x] Documentation makes clear that leases are simulated and not applied to
      host networking.
