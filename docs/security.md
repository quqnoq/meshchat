# Security

> **Status: experimental, not independently audited.**
> This page describes what `Core.kt` does today.

## Cryptography overview

| Purpose | Primitive |
|---|---|
| Identity and signatures | ECDSA, P-256, SHA-256 |
| Classical key agreement | ECDH, P-256 |
| Post-quantum key agreement | ML-KEM-768 or ML-KEM-1024 (FIPS 203), BouncyCastle |
| Key derivation (direct messages) | Versioned HKDF-SHA256 over ECDH || ML-KEM |
| Message encryption | AES-256-GCM; ChaCha20-Poly1305 inner layer (on by default) |
| New group key from passphrase | Argon2id, 32 MiB, 3 iterations, random 16-byte salt |
| Legacy group messages | PBKDF2-HMAC-SHA256, 600,000 iterations (read-only compatibility) |
| Private key storage | AES-256-GCM wrapping key in Android Keystore; StrongBox preferred |

## Direct messages

Every device has a long-term EC identity key and ML-KEM-768 and ML-KEM-1024
keys. The signed `PUB2` capability frame announces both KEM public keys;
legacy `PUB` announcements and packets continue to be accepted. Version 2
packets are sent only to contacts which have announced `PUB2`.

To send a version 2 message:

1. A fresh ephemeral EC key pair is made for this message and used for ECDH
   with the recipient's EC public key.
2. ML-KEM-768 or ML-KEM-1024 encapsulates a second secret to the recipient's
   matching public key. ML-KEM-768 remains the default; the sender can select
   ML-KEM-1024 for a contact that announced support.
3. HKDF-SHA256 extracts from the ordered input `ECDH || ML-KEM`, then expands
   with the protocol label, version, KEM identifier, both EC public keys,
   ciphertext transcript, and an AES-specific key label.
4. The inner payload holds the sender's public key, an ECDSA signature and
   the text. The signature covers the packet ID, recipient key, sender key
   and text, so a message cannot be redirected to another recipient or
   forged by a relay.
5. The payload is zero-padded to 256, 512, 2048 or 4096 bytes to hide the
   exact length.
6. The result is encrypted with AES-256-GCM using a fresh per-message
   ephemeral hybrid key and random 96-bit nonce.

The version 1 six-field packet format and its original key derivation remain
supported for contacts which have not announced version 2. Version 2 uses an
explicit `D|2|kem-id|...` prefix. Version 3 (`D|3|kem-id|...`) encrypts with
ChaCha20-Poly1305 first and AES-256-GCM second. The two independent keys use
different HKDF labels, and protocol version, KEM variant, and the public-key
transcript are included in each derivation. Direct-message hybrid keys are
fresh for every message.

Wire format: `id|ttl|ephPub|kemCt|iv|ct` (base64 fields). Nothing in a packet
names the sender or the recipient. The sender is inside the ciphertext, and
every device simply tries to decrypt every packet it sees.

## Delivery confirmation (second check mark)

When a direct message arrives, the receiving phone sends back an ordinary
encrypted, signed direct message that carries only the 64-bit wire id of the
message it confirms (`\u0001ACK1:<id>`). The sender accepts it only from the
contact the message was sent to, and then shows a second check mark. It means
"the contact's phone received this", not "the person read it".

- Confirmations are sent only to contacts whose app announced the `ack`
  capability (a signed `CAP|key|ack|signature` frame), so older versions never
  see them as odd text. Confirmations are never confirmed again.
- They use the same encryption, padding, relay and jitter as any message.
- Cost: one extra small packet per message, and the sender learns roughly when
  the contact's phone was reachable. The menu item "Delivery confirmation" turns
  sending them off; the second check mark then never appears for you.

## Forward secrecy (on by default, can be switched off)

While the menu item "Forward secrecy (daily keys)" is on (the default), a phone makes a new set
of epoch keys every 24 hours: an EC P-256 pair and ML-KEM-768 and ML-KEM-1024
pairs. It announces the public halves in an `EPOCH` frame signed with **both**
ECDSA and ML-DSA-65 (a contact whose ML-DSA key is not known yet is not trusted for
epoch keys), and encrypts to a contact's epoch keys when it knows a set younger
than 30 hours. The key agreement is the same hybrid ECDH + ML-KEM derivation as
before, with the identity still bound into the signature and the key derivation.

The receiving phone tries the long-term keys first and then each stored epoch key
set, so a packet carries no key id and nothing new about the recipient is visible
on the air. The private halves are wrapped with the Keystore key like the identity
keys, and are deleted 43 hours after they were made: 30 hours during which senders
may still use them, plus the 12 hours a message may take to arrive, plus an hour of
margin.

What it gives: someone who later takes the phone's long-term keys or its saved data,
and who recorded earlier traffic, cannot open messages that were encrypted to epoch
keys that have since been deleted. What it does not give:
- Protection for the last day or so of traffic, whose epoch keys still exist.
- Protection from someone who holds the unlocked phone, or its Keystore, now.
- Per-message forward secrecy (that needs one-time prekeys; see
  forward-secrecy-design.md for the trade-off).
- Any change for a contact whose app is older or has the switch off: messages to
  them use their long-term keys as before.
- A guarantee about flash storage: deleting a value from the app's saved data does
  not promise that old bytes are wiped from the chip.

Cost: one more EPOCH announcement per connection (about 8 KB), and up to two extra
trial decryptions for a packet that is not for the phone.

## Messages through another app

A direct message can be copied as `MC-MSG:` text and sent through another app such as
WhatsApp; only the recipient's phone can open it. `MC-KEY:` text carries the signed
public keys for contacts who never met over Bluetooth. A pasted message must be opened
within 40 hours (radio packets: 12). It is encrypted to the long-term keys, so it has no
forward secrecy. The carrying app still sees who sent text to whom, and when.

## Contacts and verification

Devices announce themselves with a `PUB` frame: name, EC public key, ML-KEM
public key and an ECDSA signature over all three. A contact is accepted only
if the signature is valid, so nobody can attach someone else's key to a name.

This proves that the sender holds the key. It does **not** prove who the
person is. Names are self-chosen, so an unverified contact can pretend to be
anyone. Compare fingerprints in person or over another trusted channel and
mark the contact as verified (shown with a check mark).

## Group chat

New group messages derive a key with Argon2id and a fresh random salt carried
with the ciphertext. `E5:` messages use AES-256-GCM; `E6:` messages use
ChaCha20-Poly1305 inside AES-256-GCM with separate HKDF-derived keys. In both,
the text is padded to 256, 512, 2048 or 4096 bytes before encryption. The
unpadded `E2:`/`E4:` frames and the PBKDF2 `E:`/`E3:` frames remain readable.
Older app versions cannot read `E5:`/`E6:` messages.

A passphrase is required. Without one the app sends no group message, and unencrypted
group frames are ignored.

## Storage

- Private keys are encrypted with a Keystore-held AES key before they are
  saved. New wrapper keys request StrongBox where available and fall back to
  Android Keystore when the device has no StrongBox. Existing wrapped identity
  keys are re-encrypted under the new key before the legacy alias is removed.
- Chat history and the relay queue are kept in memory only (history keeps
  the last 400 items) and are lost when the app is closed.
- The app has no message database, so there is no persisted chat database to
  encrypt.
- The manifest sets `allowBackup=false`.

## What it protects

- **Confidentiality** of direct messages against eavesdroppers and relays,
  including against future quantum computers (ML-KEM).
- **Integrity and authenticity**: tampering is detected and relays cannot
  forge messages.
- **Sender and recipient privacy from relays** for direct messages.
- **Message length**, partly, through padding (see the limit below).

## Known limitations

- **Forward secrecy is daily, not per message, and needs both phones on the new
  version.** With the switch off, or with a contact whose app is older, messages are encrypted to the recipient's
  long-term keys: if those keys are extracted from a phone, recorded traffic can be
  decrypted. With the switch on (the default) on both phones, only traffic encrypted to epoch keys
  that still exist (at most about two days) is exposed.
- **Post-quantum signatures (experimental).** Announcements, direct messages
  and group messages also carry an ML-DSA-65 signature. It is required only
  from senders whose ML-DSA key this phone has already stored. The first key
  seen is kept. The verify dialog shows a SHA-256 fingerprint of it next to the
  EC fingerprint, and both must be compared. The contact PIN and QR code still
  cover only the EC key, and a contact verified before its ML-DSA key arrived
  is not covered for that key (the dialog says so). So an attacker able to
  break ECDSA before the first exchange could substitute a key for a contact
  whose ML-DSA fingerprint has not been compared.
- **Kuznyechik layer (experimental).** On by default: Kuznyechik-CTR with
  HMAC-Streebog-256 inside AES-GCM, for group messages and for direct messages
  to contacts that announced support. It is a custom composition that has not
  been reviewed, and it adds nothing against weak passphrases or stolen keys.
- **A PIN is not verification.** Adding a contact by PIN or QR code does not mark it
  verified. Compare both fingerprints in the verify dialog first.
- **First-contact trust.** Unverified contacts can be impersonated.
- **Replay.** Direct and group messages carry a signed timestamp and are refused
  outside a 12-hour window (10 minutes into the future). Inside that window the
  duplicate memory (up to 2048 packet hashes) rejects repeats, and it now survives
  an app restart: only the SHA-256 of each packet and the hour it was seen are
  stored, for 13 hours. Clearing the app's data clears it, and a packet captured
  within the window can still be replayed once to a phone that never saw it.
- **TTL is not authenticated.** It changes at every hop, so it cannot be signed.
  A relay can lower it (to stop a packet early) but can no longer raise it: a
  phone never forwards a packet with more than 6 hops left, the most the app
  ever sends.
- **Packet IDs.** IDs are 64-bit random values and are inside the signature.
  Duplicate detection does not use the ID alone but a hash of the whole packet
  without its TTL, so a node that copies an ID cannot make others drop the real
  packet.
- **Message length is only partly hidden.** The inside of a message is padded to
  256, 512, 2048, 4096, 8192 or 9216 bytes before encryption. Keys and signatures
  alone take about 3.5 KB, so every normal message (up to the 4000-byte limit) is
  padded to 8192 and every sealed one to 9216. Whether a packet is a message, a
  confirmation or a contact announcement can still be guessed from timing and size.
- **Flooding.** The relay queue holds 256 entries (oldest dropped first) and
  drops an entry after 13 hours, so stale or junk packets do not stay and are
  not offered to every phone that connects. New
  packets are accepted at a burst of 128 and then 4 a second, for all peers
  together. Each peer address also has its own budget of a burst of 64 and then
  2 a second, so one flooding peer cannot use up the shared budget, and may open
  at most 40 connections a minute. Packets over these rates are not stored, so
  honest peers offer them again later (a full queue of 256 takes about a minute
  and a half to catch up on, not half a minute). A flooder in
  radio range can still slow delivery to you, but can no longer make the phone
  decrypt without limit.
- **Group flooding.** A group frame already shown is dropped before any costly work.
  Key derivation is limited to a burst of 32 and then 1 every 2 seconds per peer, and a
  burst of 64 and then 1 a second in total. A frame that failed to open is not tried
  again until the app is restarted. Under a flood, real group messages arrive later.
- **Connection handling.** Lines are read with a hard length limit, a watchdog
  closes any exchange that runs longer than 60 seconds or in which one single
  line takes more than 15 seconds to arrive once its first character has come
  (a slow-drip peer), at most 3 connections
  run at once, and each peer address may open at most 40 incoming connections a
  minute. Decryption attempts are limited as described under Flooding.
- **Traffic patterns.** A random delay (200 to 600 ms by default, adjustable
  or off in the menu) is added once per connection before queued messages are
  sent. It does not hide that two phones exchange data, how often, or how many
  bytes, and it should not be relied on against someone who records radio
  traffic.
- **Bluetooth transport.** The app uses insecure RFCOMM sockets, so
  Bluetooth pairing gives no protection here. Any device in range can open
  a connection. All security comes from the app layer.
- **Metadata.** The app-level announcement uses the generic name `MeshChat`
  rather than the Android Bluetooth name. Contact-directory forwarding is
  disabled by default and can be enabled in the menu; public keys still have
  to be announced to establish direct chats. Bluetooth itself may expose
  transport metadata, and group frames still reveal the room name and sender
  key.
- **Group passphrases.** New frames use per-message random Argon2id salts, but
  weak passphrases remain vulnerable to offline guessing. Historical PBKDF2
  frames used a salt derived from the room name. Everyone with the passphrase
  can read group messages, and members cannot be removed.
- **Compromised phone.** Malware or a rooted device can read messages and
  keys.

## Hardening roadmap

1. Connection limits: done (exchange watchdog, per-line read timeout, line-length limit, per-peer connection rate limit, and a per-peer limit on new packets, which also limits what a peer can add to the relay queue). Queued packets also expire after 13 hours.
2. A per-hop way to authenticate TTL (the ID is already 64-bit and signed, and TTL can no longer be raised by a relay).
3. Replay protection that survives restarts (done for the duplicate memory). Per-sender counters were considered and judged not worth a format change: a packet replayed to a phone that never saw it cannot be told from a delayed delivery, and the 12-hour window plus the duplicate memory already cover the rest.
4. Per-message forward secrecy (one-time prekeys or a ratchet). Daily epoch keys are done, see above.
5. Stronger group keys (random salt, per-member keys).
6. Include the ML-DSA key in the verified fingerprint. Partly done: the verify dialog shows and asks to compare its SHA-256. Still open: one combined fingerprint, the ML-DSA key in the PIN and QR code, and remembering which ML-DSA key a contact was verified with.
7. Independent review of the crypto code.

## Reporting vulnerabilities

Please open a private security advisory on GitHub (Security tab), or
contact the maintainer. Do not post exploit details in public issues.
