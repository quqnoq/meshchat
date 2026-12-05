# Security

> **Status: experimental, not independently audited.**
> This page describes what `Core.kt` does today.

## Cryptography overview

| Purpose | Primitive |
|---|---|
| Identity and signatures | ECDSA, P-256, SHA-256 |
| Classical key agreement | ECDH, P-256 |
| Post-quantum key agreement | ML-KEM-768 (FIPS 203), BouncyCastle |
| Key derivation (direct messages) | HMAC-SHA256 extract-and-expand over both secrets |
| Message encryption | AES-256-GCM, random 96-bit IV |
| Group key from passphrase | PBKDF2-HMAC-SHA256, 600,000 iterations |
| Private key storage | Sealed with an AES-256-GCM key in Android Keystore |

## Direct messages

Every device has a long-term EC identity key and a long-term ML-KEM key.
To send a message:

1. A fresh ephemeral EC key pair is made for this message and used for ECDH
   with the recipient's EC public key.
2. ML-KEM encapsulates a second secret to the recipient's ML-KEM public key.
3. The AES key is derived from **both** secrets, bound to the ephemeral
   public key and the KEM ciphertext. An attacker has to break both ECDH
   and ML-KEM to read the message.
4. The inner payload holds the sender's public key, an ECDSA signature and
   the text. The signature covers the packet ID, recipient key, sender key,
   text and timestamp, so a message cannot be redirected to another recipient or
   forged by a relay.
5. The payload is zero-padded to 256, 512, 2048 or 4096 bytes to hide the
   exact length.
6. The result is encrypted with AES-256-GCM.

Wire format: `id|ttl|ephPub|kemCt|iv|ct` (base64 fields). Nothing in a packet
names the sender or the recipient. The sender is inside the ciphertext, and
every device simply tries to decrypt every packet it sees.

## Contacts and verification

Devices announce themselves with a `PUB` frame: name, EC public key, ML-KEM
public key, a timestamp and an ECDSA signature over all of them. A contact is
accepted only if the signature is valid, so nobody can attach someone else's
key to a name. An announcement that is not newer than the stored one is
ignored, so an old one cannot roll a contact back.

This proves that the sender holds the key. It does **not** prove who the
person is. Names are self-chosen, so an unverified contact can pretend to be
anyone. Compare fingerprints in person or over another trusted channel and
mark the contact as verified (shown with a check mark). The fingerprint is the
SHA-256 of the EC public key; the short ID is its first 64 bits.

## Group chat

A room key is derived from room name and passphrase with PBKDF2. Messages
are encrypted with AES-256-GCM, with the room name as authenticated data,
and signed with the sender's EC key.

Group messages are sent **unencrypted** only if the user ticks "No
encryption". The passphrase is not saved: after a restart, an encrypted room
cannot send until it is entered again.

## Storage

- Private keys are encrypted with a Keystore-held AES key before they are
  saved. The Keystore key is not tied to user authentication. If a saved key
  cannot be opened, the app reports an error and does not replace it.
- Chat history and the relay queue are kept in memory only (history keeps
  the last 400 items) and are lost when the app process ends. IDs of messages
  already shown are saved so replays are still rejected after a restart.
- The manifest sets `allowBackup=false`.

## What it protects

- **Confidentiality** of direct messages against eavesdroppers and relays,
  including against future quantum computers (ML-KEM).
- **Integrity and authenticity**: tampering is detected and relays cannot
  forge messages.
- **Sender and recipient privacy from relays** for direct messages.
- **Message length**, partly, through padding.

## Known limitations

- **No forward secrecy.** Messages are encrypted to the recipient's
  long-term keys. If those keys are extracted from a phone, recorded
  traffic can be decrypted.
- **Signatures are not post-quantum.** ECDSA could be broken by a future
  quantum computer, which would allow forgery. Confidentiality stays
  protected by ML-KEM.
- **First-contact trust.** Unverified contacts can be impersonated.
- **Replay.** Messages older than 12 hours or more than 10 minutes in the
  future are rejected. Within that window, the IDs of the last 4096 direct
  and 4096 group messages are remembered; a flood of validly signed messages
  could push older IDs out.
- **TTL is not authenticated.** A relay can raise or lower it.
- **Flooding.** The relay queue holds 256 entries (oldest dropped first)
  and there is no per-peer rate limit. Every new packet costs a decryption
  attempt. A flood of new contacts can evict unverified contacts.
- **Connection handling.** At most 3 incoming connections are handled at
  once, each limited to 60 seconds and 1000 frames.
- **Bluetooth transport.** The app uses insecure RFCOMM sockets, so
  Bluetooth pairing gives no protection here. Any device in range can open
  a connection. All security comes from the app layer.
- **Metadata.** The device's Bluetooth name, public keys and the contact
  list are sent in the clear to every connected peer (contacts are passed
  on). Group frames reveal the room name and the sender's public key.
- **Group passphrases.** The PBKDF2 salt comes from the room name, so weak
  passphrases can be guessed offline from captured traffic. Everyone with
  the passphrase can read everything, and members cannot be removed.
- **Compromised phone.** Malware or a rooted device can read messages and
  keys.

## Hardening roadmap

1. Per-peer rate limits.
2. Authenticate TTL.
3. Forward secrecy (for example one-time prekeys or a ratchet).
4. Stronger group keys (random salt, per-member keys).
5. Post-quantum signatures when practical.
6. Independent review of the crypto code.

## Reporting vulnerabilities

Please open a private security advisory on GitHub (Security tab), or
contact the maintainer. Do not post exploit details in public issues.
