# Forward secrecy: design proposal

> **Status:** the *rotating epoch keys* variant (see "Alternative worth considering
> first" below) is **implemented** and on by default; see "Forward secrecy" in
> [security.md](security.md) and `EpochKeys.kt`. The **one-time prekeys** design in
> this file is still only a proposal and is not in the app.

## The problem

A direct message is encrypted to the recipient's **long-term** EC and ML-KEM keys
(the sender's ephemeral EC key only protects the sender's side). If a phone's
identity keys are ever extracted, every recorded packet addressed to it can be
decrypted. This is the first item under "Known limitations" in
[security.md](security.md).

## Idea: one-time prekeys (X3DH style, hybrid)

MeshChat is store-and-forward and the recipient is often offline, so a live
handshake or a ratchet that needs replies is not possible for the first message.
One-time prekeys solve that:

1. Each phone makes a batch of prekeys (for example 20), each one an EC P-256 key
   pair plus an ML-KEM-768 key pair, and keeps the private halves wrapped with the
   Android Keystore key, like the identity keys.
2. It announces the public halves in new signed frames (`PREKEY|ecKey|id|ec|kem|sig|pqSig`),
   signed with ECDSA and ML-DSA like `PUB2` and `PUB3`. One prekey per frame keeps
   each line under `MAX_LINE_CHARS` (an ML-KEM-768 public key is 1184 bytes).
3. A sender takes **one unused prekey** of the contact, marks it used locally, and
   runs the existing hybrid derivation (ECDH || ML-KEM through HKDF) against the
   prekey instead of the long-term keys. The packet is a new version, `D|4|...`,
   and carries the prekey id.
4. The recipient decrypts with that prekey's private halves and then **deletes
   them**. After that, stealing the phone no longer reveals the message, and a
   replayed packet cannot be opened a second time.
5. When a contact has no unused prekeys left, the app falls back to the current
   long-term-key format (no forward secrecy) and shows that in the chat, instead of
   failing to send.

The signature, padding, ChaCha20-Poly1305, Kuznyechik and AES-GCM layers stay as
they are. Only the key agreement input changes.

## Costs and risks

- **Metadata.** Today nothing in a packet names the recipient. A prekey id would
  let a relay link packets to one recipient. Options: derive a short tag from the
  prekey (still linkable per prekey, but not across prekeys), or trial-decapsulate
  every unused prekey (about 20 ML-KEM operations per packet, costly on old phones).
  This needs a decision before any code.
- **Storage.** Prekey private keys must survive app restarts (they are wrapped with
  Keystore) until used, which adds the first persistent, deletable secret store
  other than the identity.
- **Exhaustion.** A sender that takes prekeys without sending can drain a contact's
  batch; the contact must refill through the normal contact exchange.
- **Loss.** A phone that loses its data loses its unused prekeys; senders then
  hold ones that never open. Packets sent to them need a retry on another prekey.
- **Compatibility.** `D|4` is only sent to contacts that announced prekeys, the
  same way `D|2` and `D|3` are gated today.

## Alternative worth considering first: rotating epoch keys

One-time prekeys leak a recipient tag (see Costs and risks). A simpler variant
avoids that:

- Each phone makes a fresh EC P-256 and ML-KEM key pair every 24 hours (the
  *epoch keys*), announces the new public halves in a signed frame, and keeps the
  private halves wrapped by the Keystore.
- A sender uses the contact's latest epoch keys. The packet carries **no key id**;
  the recipient simply tries the current and the previous epoch key (two trial
  decryptions, no new metadata).
- Messages older than 12 hours are refused anyway, so a private epoch key is
  deleted about 13 hours after it was replaced. Stealing the phone then reveals at
  most the last day of recorded traffic, not everything ever received.
- It is weaker than one-time prekeys (forward secrecy per day, not per message),
  but it needs no per-message state and no new recipient tag.

It still touches the core key agreement (the ECDH input is no longer the identity
key), so it needs the same tests and two-phone trial described below.

## Before writing code

- Decide the metadata question above.
- Unit tests in the style of `SealedMessageTest`: round trip, prekey deleted after
  use, replay of the same packet fails, fallback when empty, `D|2`/`D|3` unchanged.
- Test between two real phones. A mistake here makes messages unreadable, so it
  should ship behind a menu switch, off by default, until it has been used for a while.
