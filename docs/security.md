# Security

> **Status: experimental, not audited.**

## Cryptography

| Purpose | Primitive |
|---|---|
| Key agreement | ECDH |
| Message encryption + integrity | AES-256-GCM |

<!-- TODO: document the curve, the key derivation function (KDF), nonce/IV
     handling and message format exactly as implemented in Core.kt. -->

## What it aims to protect

- **Confidentiality** of message content from anyone listening to the
  Bluetooth link.
- **Integrity** of messages: AES-GCM detects tampering with ciphertext.

## What it does NOT protect (yet)

- **Man-in-the-middle at first contact.** ECDH alone does not prove who you
  are talking to. Contacts must be verified by comparing key fingerprints
  out of band (in person or over another trusted channel).
- **Metadata.** Bluetooth addresses and the fact that two devices
  communicate are not hidden.
- **Malicious relay nodes.** A relaying device could drop, delay or replay
  messages.
- **A compromised phone.** Malware or a rooted device can read messages
  after decryption.
- **Forward secrecy** is only provided if session keys are ephemeral and
  rotated. <!-- TODO: state whether this holds in the current version. -->

## Hardening roadmap

1. Relay limits and validation (hop count, size, rate, duplicate detection).
2. Sender signatures so messages cannot be forged by relays.
3. Key fingerprints and contact verification.
4. Independent review of the crypto code.

## Reporting vulnerabilities

Please open a private security advisory on GitHub (Security tab), or
contact the maintainer. Do not post exploit details in public issues.
