# Multi-hop Relay

**Goal:** a message from device A can reach device C through device B, even
when A and C are never in Bluetooth range of each other.

A ──bluetooth──> B ──bluetooth──> C
      (relay, store-and-forward)

## How it works

- Every installed device can act as a relay.
- A relay stores a message it cannot deliver yet and forwards it when the
  next hop becomes reachable (store-and-forward).

<!-- TODO: describe the real mechanism: message ID, hop counter / TTL,
     duplicate suppression, queue size and expiry. -->

## Rules relays must enforce

| Rule | Why |
|---|---|
| Maximum hop count (TTL) | Stop messages circulating forever |
| Maximum message size (4000 bytes) | Prevent memory abuse |
| Duplicate detection by message ID | Stop loops and replay |
| Rate and queue limits per peer | Resist flooding |
| Expiry of queued messages | Bound storage use |

## Open questions

- Do relays see only ciphertext (end-to-end encrypted)? This should be
  documented explicitly.
- How are senders authenticated across hops? (signatures, see security.md)
