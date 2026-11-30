# DHCP Client Simulation: MVP Implementation Plan

## Goal

Demonstrate the DHCP Discover → Offer → Request → ACK workflow safely without
requiring a live DHCP server or sending DHCP broadcasts to a network. The MVP
uses an in-memory mock server, an optional localhost-only terminal demo, and a
Tkinter GUI. A lease is simulated and is never applied to the host operating
system.

## Revised scope

- Live-network DHCP is not required for this project.
- The mock server is authoritative for pool allocation and lease expiration.
- The GUI runs the client and mock server in memory and shows pool/lease state.
- The terminal mock server/client may use localhost UDP to demonstrate
  separate processes, but must remain bound to loopback.
- `SOCK_RAW`, live broadcast/interface selection, real DHCP server
  interoperability, and live Wireshark capture are out of MVP scope.
- Keep any optional live transport separate from mock demos and do not use it
  for project acceptance testing.

## Implementation steps and completion evidence

### 1. Packet and lease behavior

- Construct DHCP Discover and Request packets with Scapy.
- Validate Offer, ACK, and NAK responses against message type, transaction ID,
  client MAC, offered address, server identifier, and lease duration.
- Reject malformed or mismatched responses.

**Evidence:** Offline packet tests cover valid and invalid packet cases.

### 2. DORA state machine

- Run Discover → Offer → Request → ACK using the injectable transport.
- Only report a lease after a matching ACK.
- Handle timeout, NAK, and invalid Offer/ACK paths.

**Evidence:** State-machine tests pass using fake responses.

### 3. In-memory mock server and lease pool

- Allocate unique addresses from a configurable inclusive IPv4 range; default
  to `192.0.2.10` through `192.0.2.20`.
- Track offers and active leases by client MAC.
- Release addresses after lease expiration and report pool exhaustion.
- Keep state in memory; it resets when the server instance exits.

**Evidence:** Tests cover unique allocation, reuse for a client, pool
exhaustion, and offer/lease expiry.

### 4. User-facing mock demos

- Provide a localhost-only UDP server/client demo for separate terminal
  processes.
- Provide a Tkinter/ttk desktop frontend that uses the in-memory server
  directly, displays pool availability and active lease details, and requests
  leases with a button.
- Clearly indicate that leases are simulated and not applied to the host.

**Evidence:** Terminal integration tests and GUI logic tests pass; the GUI
initializes successfully in a graphical environment.

### 5. Documentation and final verification

- Document setup, test command, terminal mock demo, GUI launch command, and
  technology stack.
- State that the project does not need or perform live DHCP traffic.
- Run all unit tests and confirm imports/compilation.

**Evidence:** A new user can run either mock demo and reproduce a successful
DORA simulation without network access.

## Completion status

The revised MVP is complete when all behaviors above pass. Live-network
transport or `SOCK_RAW` experiments are optional future work only and must not
be represented as required MVP functionality.
