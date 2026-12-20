# Architecture

MeshChat is an offline, encrypted chat app for Android. Devices talk to each
other directly over Bluetooth (RFCOMM). No internet or server is involved.

## Code layout

All code lives in `app/src/main/java/com/example/meshchat/`:

| File | Responsibility |
|---|---|
| `Core.kt` | Cryptography, identity, contacts, relay queue, Bluetooth exchange, message handling, epoch-key handling |
| `MeshService.kt` | Background (foreground) service for Bluetooth mesh communication |
| `MainActivity.kt` | Terminal-style user interface: chat, dialogs, menu, QR scan and profile photo |
| `Contracts.kt` | Shared types and constants (themes, accent colors, language, chat items) |
| `EpochKeys.kt` | Daily forward-secrecy key pairs (EC, ML-KEM-768, ML-KEM-1024): creation, restore, expiry and the signed announcement input |
| `GostLayer.kt` | Experimental Kuznyechik-CTR + HMAC-Streebog-256 inner layer |
| `PqSign.kt` | ML-DSA-65 post-quantum signatures |
| `Padding.kt` | Fixed-size padding of encrypted messages |
| `Jitter.kt` | Random send delay for queued messages |
| `Pin.kt` | The 12-character contact PIN, derived from the SHA-256 of the EC public key |

Tests are in `app/src/test/java/com/example/meshchat/` and cover the crypto
layers (`EpochKeysTest`, `SealedMessageTest`, `PqSignTest`, `GostLayerTest`,
`ChaCha20Poly1305SuiteTest`), padding and jitter. They run with
`gradle testDebugUnitTest` (see [building.md](building.md)).

## Inside Core.kt

`Core.kt` holds two things:

- **`MeshCrypto`**: a stateless object with all cryptographic functions
  (key generation, ML-KEM, signatures, key derivation, packet wrap and
  open, group encryption). See [security.md](security.md).
- **`Core`**: a singleton that owns the state of the app:
  - identity keys (EC and ML-KEM), loaded or created on first start
  - settings (theme, accent color, language, app lock, group mode)
  - contacts with their public keys, signatures and verified marks
  - the relay queue and duplicate-detection memory
  - the Bluetooth server and client threads
  - the chat items shown on screen (last 400)

`Core` tells the interface about changes through a hook (`onItem` for new
messages, `onContacts` for contact changes).

## What is stored where

| Data | Location |
|---|---|
| Private keys (identity and epoch keys) | Saved, encrypted with an Android Keystore key. Epoch keys are deleted 43 hours after creation |
| Public keys, contacts, signatures, verified marks, contacts' epoch announcements | Saved in app preferences |
| Settings (theme, accent, language, app lock, group name, group mode, forward secrecy switch) | Saved in app preferences |
| Duplicate memory | Only the SHA-256 of each packet and the hour it was seen, up to 2048 entries, kept 13 hours, also across restarts |
| Profile photo | Saved as a file in the app's private folder |
| Group passphrase | **Never saved**; must be entered again after a restart |
| Chat history, relay queue | RAM only, lost when the app closes |

## Message flow

**Sending a direct message**

1. The text is checked against the size limit.
2. The recipient's EC and ML-KEM public keys are looked up.
3. `MeshCrypto.wrap` signs, pads and encrypts the message into a packet.
4. The packet goes into the relay queue.
5. The next Bluetooth exchange with any connected device carries it onward
   (see [relay.md](relay.md)).

**Receiving**

1. A frame arrives during a Bluetooth exchange and goes to `onWireLine`.
2. `PUB` frames update contacts, `GRP` frames are handled as group messages,
   anything else is treated as a direct packet.
3. A direct packet is checked for duplicates, queued, and decrypted if it
   is addressed to this device.
4. A valid message is added to the chat and the interface is notified.

## Threads

- One thread accepts incoming Bluetooth connections.
- One thread connects to paired devices in a loop. It waits about 4 seconds
  between rounds while there is traffic and 15 seconds when idle; a single
  connection attempt times out after 8 seconds.
- Each message send runs on its own short-lived thread.
- Shared data (contacts, verified set, relay queue, duplicate memory) is
  protected with `synchronized` blocks.

## Dependencies

- **BouncyCastle** (`bcprov-jdk18on`) for ML-KEM, ML-DSA and the Kuznyechik layer.
- **ZXing** (`zxing-android-embedded` and `zxing:core`) for QR codes.
- Android platform APIs for EC, AES-GCM, Keystore and Bluetooth.

How the app is built is described in [building.md](building.md).

## Planned structure

As the code grows, split `Core.kt` into packages: `crypto/` (MeshCrypto),
`bluetooth/` (exchange and sockets), `relay/` (queue and duplicate memory),
`contacts/` and `ui/`, so each part can be tested and reviewed on its own.
Unit tests for `MeshCrypto` are the best first step because it has no
dependency on the Android UI.
