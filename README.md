# DHCP Client Simulation

A Python DHCP client project that constructs and parses DHCP packets, runs the
Discover → Offer → Request → ACK exchange, and reports a lease without applying
network settings to the host computer.

## Current implementation

- DHCP Discover and Request packet builders use Scapy and include the BOOTP
  transaction ID, client MAC, broadcast flag, UDP ports, and DHCP options.
- Offer and ACK parsers validate the response layers, message type, transaction
  ID, client MAC, offered address, server identifier, and lease time where
  required. A matching DHCP NAK is detected explicitly.
- The client has INIT, SELECTING, REQUESTING, BOUND, and FAILED states and
  reports a lease only after a matching ACK.
- The exchange uses an injectable transport interface. A fake transport
  supports offline DORA tests; the live adapter sends BOOTP/DHCP payloads over
  an IPv4 UDP socket with `SO_BROADCAST`, bound to client port 68 and sent to
  broadcast address `255.255.255.255` on server port 67.
- The in-memory mock server allocates addresses from a configurable pool,
  tracks pending offers and leases by client MAC, and reuses addresses after
  offer or lease expiration. Its records exist only for the lifetime of the
  server object.
- The client does not configure the host's address, routes, or DNS settings.

The current packet, state-machine, UDP transport, and mock-server implementation
has 39 passing unit tests covering packet construction, valid and invalid
replies, DORA success, timeout/NAK behavior, pool allocation, pool exhaustion,
offer/lease expiration, and GUI lease-pool logic. The isolated mock-client demo
uses UDP on localhost only; it does not send DHCP traffic onto the network.

## Project layout

```text
Project Scope/             Assignment brief and implementation plan
src/dhcp_client/
  client.py                Client state machine and UDP broadcast transport
  gui.py                   Tkinter desktop lease-pool simulator
  mock_client.py           Terminal client with pool-full retry behavior
  mock_server.py           Localhost-only UDP mock-server runner
  packet.py                DHCP packet construction and reply validation
  server.py                In-memory mock server for offline DORA tests
tests/
  test_client.py           Fake-transport state-machine tests
  test_gui.py              GUI simulation and lease-pool logic tests
  test_mock_client.py      Localhost mock client/server tests
  test_packet.py           Offline packet construction and parsing tests
  test_server.py           In-memory server/client DORA tests
pyproject.toml             Package metadata and Scapy dependency
```

## Set up and run offline tests

From the project root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests -v
```

Run the mock-server demo in two PowerShell terminals. In terminal 1, start the
server:

```powershell
python -m dhcp_client.mock_server --lease-time 40 --pool 192.0.2.10 192.0.2.11 192.0.2.12 192.0.2.13
```

Start exactly one server and leave that terminal running. On Windows, it
exclusively reserves its localhost UDP port so a second server cannot silently
share the port with a separate lease table. If another instance already owns
the port, startup reports an error; stop the old instance with Ctrl+C before
starting a replacement.

In terminal 2, run a client:

```powershell
python -m dhcp_client.mock_client
```

Launch the desktop frontend:

```powershell
python -m dhcp_client.gui
```

The GUI shows pool addresses and current leases, including client MAC, assigned
address, and remaining lease time. **Request lease** simulates Discover → Offer
→ Request → ACK; **Refresh** updates the view. Leases are held in memory while
the window is open and reset when it closes.

Run the client in another terminal while the first lease is active. Each run
uses a newly generated client MAC address, and the single running server will
retain the first lease and assign another free pool address.
If the pool is exhausted, the client reports that all addresses are in use
and retries until a lease expires. Stop the server with Ctrl+C; all lease
records are then cleared.

The client and server use real UDP sockets restricted to `127.0.0.1`; this is a
local simulation, not a DHCP broadcast. The local demo uses an ephemeral client
port and a configurable server port (default 6767) so it does not claim
standard DHCP ports 68/67 or interfere with the computer's DHCP service.
Because traffic is loopback-only, capture on the Npcap loopback adapter if you
need to inspect these local test datagrams. Since the ports are nonstandard,
Wireshark may display them as UDP rather than decode them as DHCP. This demo
does not validate live DHCP or `SOCK_RAW`.

### Frontend technology stack

- **Language/runtime:** Python 3
- **GUI toolkit:** Tkinter with `ttk` widgets (Python standard library; no
  frontend package installation required)
- **Simulation logic:** existing `DhcpClient`, Scapy DHCP/BOOTP packet models,
  and the in-memory `MockDhcpServer`

The desktop frontend calls the in-memory server directly. It does not open a
socket, broadcast DHCP, alter host network settings, or produce Wireshark
traffic.

## Live networking status and safety

The DORA state machine and UDP broadcast transport are implemented and tested
offline with mocked sockets. The transport enables `SO_BROADCAST`, binds to
UDP port 68, and sends to broadcast UDP port 67. It does not yet select a
network interface, and live behavior has not been validated. On Windows, the
operating system's DHCP client may already be using port 68, preventing this
program from binding to it. Confirm the course's raw-socket requirement
separately: this transport uses `SOCK_DGRAM`, not `SOCK_RAW`. Do not treat it as
a validated or portable live-demo solution until tested in the intended
authorized lab environment.

`src/dhcp_client/server.py` contains the in-memory address-pool/lease logic.
`src/dhcp_client/mock_server.py` exposes it through localhost UDP for the
terminal demo. The server is deliberately restricted to `127.0.0.1`; do not
change it to listen on a network interface or broadcast domain.

The current `client.py` main guard starts the live exchange when the module is
run directly. Until the opt-in command-line flow is implemented, do not run it
on a shared or unauthorized network. DHCP broadcasts should only be tested in
an isolated lab or on a network for which you have explicit authorization.
The program is intended to report a lease only; it must never apply network
configuration to the host.

## Remaining work by person

| Owner | Remaining work | Completion evidence |
|---|---|---|
| If you are Emmanuel | Confirm the assignment's exact requirements for “raw socket,” supported OS, and demo environment. Validate the UDP transport's port-68 binding and interface behavior in the intended environment; implement explicit interface selection if required. Add or refine transport handling for any platform-specific requirements, then validate the live exchange in an authorized isolated environment. | Rubric requirements recorded; mocked transport tests pass; authorized demo verifies Discover → Offer → Request → ACK and the selected interface/ports. |
| If you Asiwaju | Add a safe, clearly opt-in CLI that shows the selected interface and DORA progress and reports errors without changing host networking. Extend lease reporting/parsing for optional subnet mask, router, and DNS details when provided. Add client tests for invalid Offer and ACK/Offer mismatch, update this README with final setup/run/platform instructions and limitations, and prepare the submission/demo checklist. Coordinate the CLI with Emmanuel's transport options. | CLI does not broadcast by default; offline tests pass; README supports a fresh setup and authorized demo; final checklist matches the course rubric. |

Emmanuel's transport interface/options should be agreed with Asiwaju before
the CLI integration. Both owners should check the final behavior against
`Project Scope/DHCP Client Simulation.pdf`; the course rubric takes precedence
over this project checklist.
