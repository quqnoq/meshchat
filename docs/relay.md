# Multi-hop Relay

**Goal:** a direct message from device A can reach device C through device
B, even when A and C are never in Bluetooth range of each other.

```
A ──bluetooth──> B ──bluetooth──> C
      (relay, store-and-forward)
```

## How devices exchange data

- Each device runs a Bluetooth RFCOMM server and accepts incoming
  connections.
- About every 8 seconds it also connects, one by one, to every paired
  device.
- On each connection the two sides swap their frames. The side that
  connected sends first, then reads; the side that accepted reads first,
  then sends. Each batch ends with an `END` line.

## What is sent in each exchange

| Frame | Content |
|---|---|
| `PUB` | Own name, public keys and timestamp, signed |
| `PUB` | Every contact already known, with its original signature |
| direct packet | Every packet in the relay queue whose TTL is above 0 |
| `GRP` | Group messages this device sent itself |

Because known contacts are passed on, devices learn about contacts of
contacts without meeting them.

## Direct message relay

Packet format: `id|ttl|ephPub|kemCt|iv|ct`

1. The sender puts the packet in its own relay queue with TTL 6 (allowed
   range 1 to 16).
2. On every exchange a packet is sent with its TTL reduced by one. A packet
   with TTL 0 is never sent.
3. A receiver hashes the packet without its TTL. If that packet is already in
   its queue, it is dropped. Otherwise it is stored and the device tries to
   decrypt it.
4. If it can decrypt and the signature is valid, the message is shown once.
   The queued copy is changed to TTL 0, so it is not forwarded again and
   stays as a marker against duplicates.
5. If it cannot decrypt, the packet stays queued and is passed on to the
   next devices that connect (store-and-forward).

With TTL 6 a packet can travel up to 6 hops.

Relays see only ciphertext. Nothing in a packet names the sender or the
recipient, so a relay cannot tell who is talking to whom. Relays cannot
verify signatures either, so they forward any well-formed packet.

## Group messages are not relayed

Group frames (`GRP`) are signed and checked, and shown if the room and
passphrase match. But a received group frame is **not** added to the relay
queue. A group message therefore reaches only the devices directly connected
to the sender, not devices further away.

## Limits in the current code

| Limit | Value |
|---|---|
| Relay queue size | 256 packets, oldest dropped first |
| Relay packet lifetime | 12 hours 10 minutes |
| Hop limit (TTL) | default 6, maximum 16 |
| Replay memory, direct and group | 4096 entries each, saved across restarts |
| Message size | `MAX_BYTES` (see `Contracts.kt`), checked on send and receive |
| Longest accepted line | `MAX_BYTES * 2 + 2048` characters |
| Incoming connections | 3 at once, 60 seconds and 1000 frames each |

The relay queue lives in RAM only. Closing the app clears it, and
undelivered packets are lost.

## Not implemented yet

- Per-peer rate limits
- Authenticated TTL (a relay can change it)
- Relaying of group messages
- Keeping the queue across restarts

See [security.md](security.md) for the risks these gaps create.
