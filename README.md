# DHCP Client Simulation

A Python DHCP simulation that exercises the Discover → Offer → Request → ACK
exchange using an in-memory server, a localhost-only terminal demo, and a
Tkinter desktop frontend. The MVP does not require or perform DHCP exchanges
with a live network and never applies lease settings to the host computer.

## Current implementation

- DHCP Discover and Request packet builders use Scapy and include the BOOTP
  transaction ID, client MAC, broadcast flag, UDP ports, and DHCP options.
- Offer and ACK parsers validate the response layers, message type, transaction
  ID, client MAC, offered address, server identifier, and lease time where
  required. A matching DHCP NAK is detected explicitly.
- The client has INIT, SELECTING, REQUESTING, BOUND, and FAILED states and
  reports a lease only after a matching ACK.
- The client uses an injectable transport interface. Tests and the GUI connect
  to the in-memory server; the optional terminal mock-server demo uses UDP on
  localhost and does not send DHCP broadcasts.
- The in-memory mock server allocates addresses from a configurable pool,
  tracks pending offers and leases by client MAC, and reuses addresses after
  offer or lease expiration. Its default inclusive pool range is
  `192.0.2.10`–`192.0.2.20`. Its records exist only for the lifetime of the
  server object.
- The client does not configure the host's address, routes, or DNS settings.

The current packet, state-machine, mock-server, and GUI implementation has 42
passing unit tests covering packet construction, valid and invalid replies,
DORA success, timeout/NAK behavior, range-based pool allocation, pool
exhaustion, offer/lease expiration, and GUI lease-pool logic. Tests and mock
demos do not send DHCP traffic to a live network.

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
python -m dhcp_client.mock_server --lease-time 40 --pool-start 192.0.2.10 --pool-end 192.0.2.20
```

The range endpoints are inclusive, so the default pool contains 11 addresses.
Use `--pool-start` and `--pool-end` to choose another range.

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

## Scope and safety

Live-network DHCP is outside the revised project requirements and is not part
of the MVP. `client.py` retains an optional UDP broadcast transport for
development, but it is not required, validated, or used by the mock demos.
Running that live entry point may send DHCP broadcasts; do not use it as the
project demo.

The project demo is the Tkinter GUI or localhost mock client/server. The
terminal mock server is restricted to `127.0.0.1`, and the GUI uses the
in-memory server directly. Neither demo configures host network settings.
Do not change the mock server to listen on a network interface or broadcast
domain.

## MVP acceptance checklist

- [x] Build and parse DHCP Discover, Offer, Request, ACK, and NAK packets.
- [x] Exercise DORA transitions against a controllable mock server.
- [x] Allocate and expire leases from an in-memory address pool.
- [x] Provide a localhost terminal demo and a Tkinter lease-pool GUI.
- [x] Verify behavior using offline/unit tests without requiring a live DHCP
  server or network access.

Live-network transport, `SOCK_RAW`, and live DHCP packet capture are deferred
and are not MVP acceptance criteria under the revised requirements.
