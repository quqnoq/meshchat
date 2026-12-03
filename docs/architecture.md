# Architecture

MeshChat is an offline, encrypted chat app for Android. Devices talk to each
other directly over Bluetooth (RFCOMM). No internet or server is involved.

## Code layout

All code lives in `app/src/main/java/com/example/meshchat/`:

| File | Responsibility |
|---|---|
| `MainActivity.kt` | Terminal-style UI (send button, copy-incoming button, message list) |
| `MeshService.kt` | Background service: Bluetooth connections and relay |
| `Core.kt` | Cryptography and message handling |
| `Contracts.kt` | Shared data types and interfaces |

<!-- TODO: confirm the exact split of responsibilities above against the code. -->

## Message flow

1. Sender types a message (max **4000 bytes**).
2. A session key is derived with ECDH between the two devices.
3. The message is encrypted with AES-256-GCM.
4. The ciphertext is sent over a Bluetooth RFCOMM connection.
5. If the recipient is not directly reachable, an intermediate device may
   store and forward it (see [relay.md](relay.md)).
6. The recipient decrypts and displays the message.

## Planned structure

As the code grows, split `Core.kt` into packages: `crypto/`, `bluetooth/`,
`relay/`, `ui/`, so each part can be tested and reviewed on its own.
