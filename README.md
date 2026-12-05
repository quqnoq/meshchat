<p align="center">
  <img src="assets/logo.svg" width="160" alt="MeshChat">
</p>

# MeshChat

[![Build MeshChat](https://github.com/quqnoq/meshchat/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/quqnoq/meshchat/actions/workflows/build.yml)
[![Release v2.0](https://img.shields.io/badge/release-v2.0-orange)](https://github.com/quqnoq/meshchat/releases/latest)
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
- **Direct chat:** end-to-end encryption with a **hybrid post-quantum key exchange**: ECDH (`secp256r1`) combined with ML-KEM-768 (NIST FIPS 203, via Bouncy Castle) through HKDF-SHA256, then AES-256-GCM. A fresh ephemeral key per message and packet padding (256 / 512 / 2048 / 4096 bytes). The message key stays safe as long as either ECDH or ML-KEM remains unbroken
- **Signed messages:** every direct message is signed with the sender's identity key (ECDSA, SHA-256) inside the encrypted payload. The signature covers the packet ID, the recipient, the sender and the message, so messages cannot be forged, altered or redirected to another recipient
- **Signed announcements and group messages:** a contact announcement (name, EC key and ML-KEM key) and every group message are signed with the sender's identity key and checked before they are accepted
- **Fingerprint verification** (`VERIFY` / `UNVERIFY`): sender names are shown in green with a ✓ only after you verify the contact; unverified senders are shown in yellow
- **Group rooms:** with a passphrase, messages are encrypted with AES-256-GCM using a key derived via PBKDF2-HMAC-SHA256 (600,000 iterations); the room name is bound to each message. A room is sent **unencrypted** only if you tick "No encryption". The passphrase is not saved and must be entered again after a restart
- Identity private keys (EC and ML-KEM) are wrapped with an Android Keystore AES-256-GCM key; Android cloud backup is disabled
- Background Bluetooth mesh service (`MeshService`) with a relay store for multi-hop forwarding of direct messages across paired devices
- Duplicate message suppression for both direct and group messages

### Appearance

- Three themes (Matrix Dark, Slate Light, Mesh Dark) and six accent colors (green, blue, purple, orange, pink, red)
- Flat message blocks: incoming messages have an accent bar on the left, and the time sits under each message
- A status strip under the header shows the mesh state and the number of contacts. System notices appear there briefly instead of cluttering the chat
- **Chat appearance** screen with a live preview: text size (S, M, L, XL), square or round bubbles, show or hide message time, theme, accent color and profile photo
- Optional local profile photo (see [How to use](#how-to-use))

### Privacy and security

- Optional device-credential app lock
- Screenshots and screen recording are blocked inside the app (`FLAG_SECURE`)
- Automatic clipboard wipe 30 seconds after copying a message
- Multi-language support (EN, ID, RU, DE)

## How to use

1. Install the same version on both phones and pair them in Android Bluetooth settings.
2. Open MeshChat on both. Each contact appears after the phones have exchanged data.
3. **Direct message:** pick a contact, type, and press the send button.
4. **Verify a contact:** open the **⋮** menu, choose **Verify Key**, and compare the fingerprints on both phones.
5. **Group:** switch to group mode from the **⋮** menu. Everyone enters the same room name and passphrase.
6. **Change the look:** open **⋮ → Chat appearance**. Tap the profile square in the header to set a photo; long-press it to remove it.

A ✓ under your message means it was queued for sending, not that it was received.

## Requirements

- Android 6.0+ (`minSdk 23`, built against `compileSdk 34`) with Bluetooth
- Both phones have the app installed and are paired in Android Bluetooth settings
- All phones in a conversation must run the **same version**: the direct message format changed with the hybrid ML-KEM key exchange, and older versions cannot read newer messages (or the other way around)

## Download

1. Open the [Releases](../../releases) page and download the latest `MeshChat.apk` (or grab `MeshChat.apk` from the **Actions** artifacts).
2. If Android asks, allow "Install unknown apps" for your browser or file manager.
3. Open the app and allow Bluetooth (and notification on Android 13+) permissions.

> **"Play Protect hasn't seen this app before":** Google shows this for any new app installed from outside the Play Store. It is not a malware verdict. Tap **Scan app** to continue. To check that your download is genuine, compare the SHA-256 in the release notes with the checksum of the file you downloaded.

> **Updating:** the release notes say whether the APK is a **Signed release APK** or a **Debug APK**.
>
> - **Signed release APK:** signed with the same key on every build, so you can install it over the old version and keep your data.
> - **Debug APK:** signed with a debug key that changes on every build, so Android refuses to install it over an old one. Uninstall the old app first. This resets your ident
