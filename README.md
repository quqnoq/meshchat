# MeshChat

Offline chat app for Android that passes messages between phones over Bluetooth, no internet needed.

## Features

- Bluetooth mesh: messages hop between paired phones
- End-to-end encryption: ECDH (secp256r1) + AES-256-GCM
- Padded messages (max 4000 bytes)
- Simple terminal-style interface

## How to use

1. Pair the phones with each other in Android Bluetooth settings.
2. Install the app and allow the Bluetooth permission.
3. Wait for contacts to appear in the dropdown, pick one, type a message, and tap KIRIM.

## Build

The APK is built automatically by GitHub Actions.

1. Open the **Actions** tab.
2. Open the latest run of **Build MeshChat**.
3. Download **meshchat-apk** under Artifacts and unzip it.

## Status

Experimental project, not audited. Don't rely on it for sensitive communication.
