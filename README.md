<p align="center">
  <img src="assets/logo.svg" width="160" alt="MeshChat">
</p>

<h1 align="center">MeshChat</h1>

Encrypted offline chat for Android. Send messages between phones over Bluetooth, no internet needed.

> **Status:** experimental and not audited. Don't rely on it for sensitive communication.

## Features

- Works offline over Bluetooth RFCOMM, no internet or server
- **Direct chat:** end-to-end encryption with ECDH (`secp256r1`) + AES-256-GCM, a fresh ephemeral key per message, and packet padding (256 / 512 / 2048 / 4096 bytes)
- **Signed messages:** every direct message is signed with the sender's identity key (ECDSA, SHA-256) inside the encrypted payload. The signature covers the packet ID, the recipient, the sender and the message, so messages cannot be forged, altered or redirected to another recipient
- **Fingerprint verification** (`VERIFY` / `UNVERIFY`): sender names are shown in green with a ✓ only after you verify the contact; unverified senders are shown in yellow
- **Group rooms:** with a passphrase, messages are encrypted with AES-256-GCM using a key derived via PBKDF2-HMAC-SHA256 (100,000 iterations); the room name is bound to each message. Rooms without a passphrase are sent **unencrypted** and the app warns you
- Identity private key is wrapped with an Android Keystore AES-256-GCM key; Android cloud backup is disabled
- Background Bluetooth mesh service (`MeshService`) with a relay store for multi-hop forwarding of direct messages across paired devices
- Duplicate message suppression for both direct and group messages
- Multi-theme UI, multi-language support (EN, ID, RU, DE), optional device-credential app lock (`FLAG_SECURE`), and automatic clipboard wipe after 30 seconds

## Requirements

- Android 6.0+ (`minSdk 23`, built against `compileSdk 34`) with Bluetooth
- Both phones have the app installed and are paired in Android Bluetooth settings
- All phones in a conversation must run the **same version**: the direct and group message formats changed and older versions cannot read newer messages

## Download

1. Open the [Releases](../../releases) page and download the latest `MeshChat.apk` (or grab `meshchat-apk` from **Actions** artifacts).
2. If Android asks, allow "Install unknown apps" for your browser or file manager.
3. Open the app and allow Bluetooth (and notification on Android 13+) permissions.

> **Updating:** builds are signed with a debug key that changes on every build, so Android refuses to install a new APK over an old one. Uninstall the old app first. This resets your identity key and your verified contacts.

## How to use

1. Pair the two phones in Android Bluetooth settings.
2. Open MeshChat on both phones so keys are exchanged over Bluetooth.
3. Select a contact from the dropdown, type a message, and tap `↑`.
4. For group chat, switch to group mode via the `⋮` menu and set the **same room name and passphrase** on every phone. Use a passphrase; without one the room is not encrypted.
5. Open the `⋮` menu to verify a contact's fingerprint (compare it with your contact over a trusted channel, such as in person), change theme/language, copy the last message, or enable app lock.

## Build from source

The APK is built automatically by GitHub Actions (`.github/workflows/build.yml`), which also generates the Gradle project and `AndroidManifest.xml`, from:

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
- Direct messages use store-and-forward with a bounded in-memory packet cache and a TTL per message. Group messages are only delivered to directly connected phones and are not relayed further.
- Group passphrases are kept in memory only and must be entered again after the app restarts. Anyone who knows the room name and passphrase can read and send messages in that room, and group senders are not authenticated.
- Contact names are learned from unauthenticated announcements, so a name can be spoofed. Always rely on the fingerprint check (`VERIFY`), not the displayed name.
- A very old message can be replayed once it has been evicted from the packet cache.
- Messages are only as private as the Bluetooth link allows: metadata such as which devices are nearby and when they connect is not hidden.
- Not audited. Treat it as an experiment.

## License

Released into the public domain under the Unlicense. See the [LICENSE](LICENSE) file.
