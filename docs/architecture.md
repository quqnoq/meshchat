# Architecture

MeshChat is an offline, encrypted chat app for Android. Devices talk to each
other directly over Bluetooth (RFCOMM). No internet or server is involved.

## Code layout

All code lives in `app/src/main/java/com/example/meshchat/`:

| File | Responsibility |
|---|---|
| `Crypto.kt` | Cryptographic functions (`MeshCrypto`) |
| `Wire.kt` | Encoding, fingerprints and replay cache |
| `Core.kt` | Identity, contacts, relay queue, Bluetooth exchange, message handling |
| `MeshService.kt` | Background (foreground) service for Bluetooth mesh communication |
| `MainActivity.kt` | Terminal-style user interface |
| `Contracts.kt` | Shared types and constants (themes, accent colors, language, chat items) |

## Inside Crypto.kt and Core.kt

- **`MeshCrypto`** (`Crypto.kt`): a stateless object with all cryptographic
  functions. See [security.md](security.md).
- **`Core`** (`Core.kt`): a singleton that owns identity keys, settings,
  contacts, the relay queue, replay memory, the Bluetooth threads and the
  chat items.

`Core` tells the interface about changes through a hook (`onItem` for new
messages, `onContacts` for contact changes). `Crypto.kt` and `Wire.kt` have
no Android dependency and are covered by unit tests in `app/src/test`.

## What is stored where

| Data | Location |
|---|---|
| Private keys | Saved, encrypted with an Android Keystore key |
| Public keys, contacts, signatures, verified marks | Saved in app preferences |
| Settings (theme, accent, language, app lock, group name, group mode) | Saved in app preferences |
| Group passphrase | **Never saved**; must be entered again after a restart |
| IDs of messages already shown | Saved in app preferences |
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

- One thread accepts incoming Bluetooth connections, with one thread for each
  connection.
- One thread connects to paired devices about every 8 seconds.
- Each message send runs on its own short-lived thread.
- Shared data (contacts, verified set, relay queue, duplicate memory) is
  protected with `synchronized` blocks.

## Dependencies

- **BouncyCastle** (`bcprov-jdk18on`) for ML-KEM.
- Android platform APIs for EC, AES-GCM, Keystore and Bluetooth.

How the app is built is described in [building.md](building.md).

## Planned structure

As the code grows, move the Bluetooth exchange, relay queue and contacts out
of `Core.kt`, and split the dialogs out of `MainActivity.kt`.

How the app is built is described in [building.md](building.md).
