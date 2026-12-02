<p align="center">
  <img src="assets/logo.svg" width="160" alt="MeshChat">
</p>

<h1 align="center">MeshChat</h1>

Encrypted offline chat for Android. Send messages between phones over Bluetooth, no internet needed.

> **Status:** experimental and not audited. Don't rely on it for sensitive communication.

## Features

- Works offline over Bluetooth, no internet or server
- End-to-end encryption: ECDH (secp256r1) + AES-256-GCM
- Padded messages (max 4000 bytes)
- Simple terminal-style interface

## Requirements

- Android phone with Bluetooth
- Both phones have the app installed and are paired

## Download

1. Open the [Releases](../../releases) page and download the latest `.apk`.
2. If Android asks, allow "Install unknown apps" for your browser.
3. Open the app and allow the Bluetooth permission.

## How to use

1. Pair the two phones in Android Bluetooth settings.
2. Open MeshChat on both phones.
3. Wait for the contact to appear in the dropdown, pick it, type a message, and tap the send button.

## Build from source

The APK is built automatically by GitHub Actions.

1. Open the **Actions** tab.
2. Open the latest run of **Build MeshChat**.
3. Download `meshchat-apk` under Artifacts and unzip it.

## Limitations

- Phones must be paired first.
- Messages travel over Bluetooth range only. Multi-hop relay: not yet.

## License

Released into the public domain under the Unlicense. See the [LICENSE](LICENSE) file.
