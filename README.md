# MeshChat

[![Build MeshChat](https://github.com/quqnoq/meshchat/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/quqnoq/meshchat/actions/workflows/build.yml)
[![Release v1.5](https://img.shields.io/badge/release-v1.5-orange)](https://github.com/quqnoq/meshchat/releases/latest)
[![License: Unlicense](https://img.shields.io/badge/License-Unlicense-blue)](LICENSE)
![Android 6.0+](https://img.shields.io/badge/Android-6.0%2B-3DDC84?logo=android&logoColor=white)

MeshChat is an encrypted offline chat app for Android. It sends text messages between phones over Bluetooth, with no internet and no server.

> **Status:** experimental and not audited. Don't rely on it for sensitive communication.

## Why MeshChat

- Works without internet, mobile data or a server.
- End-to-end encrypted direct messages with a hybrid post-quantum key exchange.
- Multi-hop relay for direct messages across paired phones.
- Open source.

## Platform Support

| Platform | Build from source | Release APK |
|---|---|---|
| Android 6.0+ | Yes | Yes |
| iOS | No | No |
| Desktop | No | No |

Download the APK from the [GitHub Releases page](https://github.com/quqnoq/meshchat/releases).

## Features

- Works offline over Bluetooth RFCOMM, no internet or server
- Text only: no photos, files or other media are sent between phones
- **Direct chat:** end-to-end encryption with ECDH (`secp256r1`) + ML-KEM-768 (optional ML-KEM-1024) through versioned HKDF-SHA256, then AES-256-GCM. A ChaCha20-Poly1305 inner layer with an independent key is on by default for contacts that support it. New and legacy direct-message formats remain readable; packet padding reduces exact-length leakage
- **Daily forward secrecy** (on by default, can be switched off): each phone makes new epoch keys every 24 hours and deletes the private halves about 43 hours later. Messages to contacts that also support it are encrypted to those keys, so keys taken from a phone later cannot open older recorded traffic. This is per day, not per message; see [docs/security.md](docs/security.md)
- **Signed messages:** every direct message is signed with the sender's identity key (ECDSA, SHA-256) inside the encrypted payload. The signature covers the packet ID, the recipient, the sender and the message, so messages cannot be forged, altered or redirected to another recipient
- **Signed announcements:** a contact announcement (name, EC key and ML-KEM key) is signed with the sender's identity key and checked before it is accepted
- **Fingerprint verification** (`VERIFY` / `UNVERIFY`): sender names are shown in green with a ✓ only after you verify the contact; unverified senders are shown in yellow
- **Copy and paste:** for contacts out of Bluetooth range, an encrypted message can be copied and sent through another app such as WhatsApp. To open one, share it to MeshChat, or copy it and open MeshChat
- **Recovery phrase:** identity keys can be created from a 12-word BIP-39 phrase and restored on another phone
- Identity private keys (EC and ML-KEM) are wrapped with an Android Keystore AES-256-GCM key, preferring StrongBox where available; Android cloud backup is disabled
- Contact directory forwarding is disabled by default; local chat history remains in memory and is not stored in a database
- Background Bluetooth mesh service (`MeshService`) with a relay store for multi-hop forwarding of direct messages across paired devices
- Duplicate message suppression
- Queued messages are sent after a random delay (adjustable or off in the menu)

### Appearance

- Three themes (Matrix Dark, Slate Light, Mesh Dark) and six accent colors (green, blue, purple, orange, pink, red)
- Flat message blocks: incoming messages have an accent bar on the left, and the time sits under each message
- A status strip under the header shows the mesh state and the number of contacts. System notices appear there briefly instead of cluttering the chat
- Optional local profile photo (see [How to use](#how-to-use))

### Privacy and security

- Optional device-credential app lock
- Optional app password, stored as an Argon2id hash. It locks the screen; it does not encrypt the keys
- Screenshots and screen recording are blocked inside the app (`FLAG_SECURE`)
- Automatic clipboard wipe 30 seconds after copying a message
- Multi-language support (EN, ID, RU, DE)

## Requirements

- Android 6.0+ (`minSdk 23`, built against `compileSdk 34`) with Bluetooth
- Both phones have the app installed and are paired in Android Bluetooth settings
- New protocol and cipher options require contacts that announce their capabilities; legacy direct-message formats continue to be accepted

## Download

1. Open the [Releases](../../releases) page and download the latest `MeshChat.apk` (or grab `MeshChat.apk` from the **Actions** artifacts).
2. If Android asks, allow "Install unknown apps" for your browser or file manager.
3. Open the app and allow Bluetooth (and notification on Android 13+) permissions.

> **"Play Protect hasn't seen this app before":** Google shows this for any new app installed from outside the Play Store. It is not a malware verdict. Tap **Scan app** to continue. To check that your download is genuine, compare the SHA-256 in the release notes with the checksum of the file you downloaded.

> **Updating:** the release notes say whether the APK is a **Signed release APK** or a **Debug APK**.
>
> - **Signed release APK:** signed with the same key on every build, so you can install it over the old version and keep your data.
> - **Debug APK:** signed with a debug key that changes on every build, so Android refuses to install it over an old one. Uninstall the old app first. This resets your identity keys and contacts, so you have to exchange contacts and verify fingerprints again.

## How to use

1. **Pair the phones** in Android Bluetooth settings, then open MeshChat on both and allow the Bluetooth permissions. The app connects to paired phones in the background and exchanges contact announcements on its own.
2. **Add a contact** from the "connect a friend" dialog. Any one of these works:
   - show your QR code and let your friend scan it (or scan theirs; the camera permission is only used for this)
   - type your friend's PIN (`XXXX-XXXX-XXXX`) in the dialog
   - type `/add XXXX-XXXX-XXXX` in the chat input. `/pin` shows your own PIN
3. **Verify the contact.** Open the contact's verify dialog, compare the fingerprint with your friend over another channel (in person, ideally), then tap **VERIFY ✓**. Until then the name is shown in yellow and could be an impersonator.
4. **Send messages.** Direct messages go to one contact and may be relayed over other paired phones.
5. **Profile.** Tap your username to change it, or to set or remove a profile photo. The photo is stored only on your phone.
6. **Recovery phrase (optional).** Open it from the menu, write the 12 words on paper and type them back. This replaces your identity, so contacts have to add and verify you again. Anyone who has the words can pose as you.
7. **Menu.** Theme, accent color, language, delivery confirmation (✓✓), forward secrecy (daily keys), contact directory sharing and the send delay are set there.

## Documentation

See [docs/](docs/README.md) for the architecture, cryptography and threat model, relay design and build instructions. Security issues: see [SECURITY.md](SECURITY.md).

## License

[The Unlicense](LICENSE)
