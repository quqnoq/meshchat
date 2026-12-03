<p align="center">
  <img src="assets/logo.svg" width="160" alt="MeshChat">
</p>

<h1 align="center">MeshChat</h1>

Encrypted offline chat for Android. Send messages between phones over Bluetooth, no internet needed.

> **Status:** experimental and not audited. Don't rely on it for sensitive communication.

## Features

- Works offline over Bluetooth RFCOMM, no internet or server
- End-to-end encryption: ECDH (`secp256r1`) + AES-256-GCM with packet padding (up to 4000 bytes) and Android Keystore key wrapping
- Direct contact chat with key fingerprint verification (`VERIFY` / `UNVERIFY`) and passphrase-protected group rooms
- Background Bluetooth mesh service (`MeshService`) with relay store for multi-hop forwarding across paired devices
- Multi-theme UI, multi-language support (EN, ID, RU, DE), optional device-credential app lock (`FLAG_SECURE`), and automatic clipboard wipe after 30 seconds

## Requirements

- Android 6.0+ (`minSdk 23`, built against `compileSdk 34`) with Bluetooth
- Both phones have the app installed and are paired in Android Bluetooth settings

## Download

1. Open the [Releases](../../releases) page and download the latest `MeshChat.apk` (or grab `meshchat-apk` from **Actions** artifacts).
2. If Android asks, allow "Install unknown apps" for your browser or file manager.
3. Open the app and allow Bluetooth (and notification on Android 13+) permissions.

## How to use

1. Pair the two phones in Android Bluetooth settings.
2. Open MeshChat on both phones so keys are exchanged over Bluetooth.
3. Select a contact from the dropdown (or switch to group mode via the `⋮` menu and set a room name + passphrase), type a message, and tap `↑`.
4. Optionally open the `⋮` menu to verify a contact's fingerprint, change theme/language, copy the last message, or enable app lock.

## Build from source

The APK is built automatically by GitHub Actions (`.github/workflows/build.yml`) from:

- `Contracts.kt` — constants, themes, translations, and helpers
- `Core.kt` — cryptography, storage, contacts, group mode, and Bluetooth RFCOMM relay
- `MeshService.kt` — foreground service keeping the Bluetooth mesh running
- `MainActivity.kt` — chat UI, dialogs, permissions, and app lock

To run a build manually:

1. Open the **Actions** tab.
2. Select **Build MeshChat** and click **Run workflow** (or open the latest completed run).
3. Download `MeshChat.apk` from **Releases** or `meshchat-apk` under **Artifacts**.

## Limitations

- Phones must be paired first in Android Bluetooth settings.
- Range and throughput depend on classic Bluetooth RFCOMM connection stability between nearby devices.
- Relaying relies on store-and-forward with a bounded in-memory packet cache and TTL per message.

## License

Released into the public domain under the Unlicense. See the [LICENSE](LICENSE) file.
