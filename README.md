<p align="center">
  <img src="assets/logo.svg" width="160" alt="MeshChat">
</p>

<h1 align="center">MeshChat</h1>

Encrypted offline chat for Android. Send text messages between phones over Bluetooth, no internet needed.

> **Status:** experimental and not audited. Don't rely on it for sensitive communication.

## Features

- Works offline over Bluetooth RFCOMM, no internet or server
- Text only: no photos, files or other media are sent between phones
- **Direct chat:** end-to-end encryption with a **hybrid post-quantum key exchange**: ECDH (`secp256r1`) combined with ML-KEM-768 (NIST FIPS 203, via Bouncy Castle) through HKDF-SHA256, then AES-256-GCM. A fresh ephemeral key per message and packet padding (256 / 512 / 2048 / 4096 bytes). The message key stays safe as long as either ECDH or ML-KEM remains unbroken
- **Signed messages:** every direct message is signed with the sender's identity key (ECDSA, SHA-256) inside the encrypted payload. The signature covers the packet ID, the recipient, the sender and the message, so messages cannot be forged, altered or redirected to another recipient
- **Fingerprint verification** (`VERIFY` / `UNVERIFY`): sender names are shown in green with a ✓ only after you verify the contact; unverified senders are shown in yellow
- **Group rooms:** with a passphrase, messages are encrypted with AES-256-GCM using a key derived via PBKDF2-HMAC-SHA256 (100,000 iterations); the room name is bound to each message. Rooms without a passphrase are sent **unencrypted** and the app warns you
- Identity private keys (EC and ML-KEM) are wrapped with an Android Keystore AES-256-GCM key; Android cloud backup is disabled
- Background Bluetooth mesh service (`MeshService`) with a relay store for multi-hop forwarding of direct messages across paired devices
- Duplicate message suppression for both direct and group messages

### Appearance

- Three themes (Matrix Dark, Slate Light, Mesh Dark) and six accent colors (green, blue, purple, orange, pink, red)
- Flat message blocks: incoming messages have an accent bar on the left, and the time sits under each message
- A status strip under the header shows the mesh state and the number of contacts. System notices appear there briefly instead of cluttering the chat
- Optional local profile photo (see [How to use](#how-to-use))

### Privacy and security

- Optional device-credential app lock
- Screenshots and screen recording are blocked inside the app (`FLAG_SECURE`)
- Automatic clipboard wipe 30 seconds after copying a message
- Multi-language support (EN, ID, RU, DE)

## Requirements

- Android 6.0+ (`minSdk 23`, built against `compileSdk 34`) with Bluetooth
- Both phones have the app installed and are paired in Android Bluetooth settings
- All phones in a conversation must run the **same version**: the direct message format changed with the hybrid ML-KEM key exchange, and older versions cannot read newer messages (or the other way around)

## Download

1. Open the [Releases](../../releases) page and download the latest `MeshChat.apk` (or grab `meshchat-apk` from **Actions** artifacts).
2. If Android asks, allow "Install unknown apps" for your browser or file manager.
3. Open the app and allow Bluetooth (and notification on Android 13+) permissions.

> **"Play Protect hasn't seen this app before":** Google shows this for any new app installed from outside the Play Store. It is not a malware verdict. Tap **Scan app** to continue. To check that your download is genuine, compare the SHA-256 in the release notes with the checksum of the file you downloaded.

> **Updating:** the release notes say whether the APK is a **Signed release APK** or a **Debug APK**.
>
> - **Signed release APK:** signed with the same key on every build, so you can install it over the old version and keep your data.
> - **Debug APK:** signed with a debug key that changes on every build, so Android refuses to install it over an old one. Uninstall the old app first. This resets your identity key and your verified contacts.

## How to use

1. Pair the two phones in Android Bluetooth settings.
2. Open MeshChat on both phones so keys (EC and ML-KEM) are exchanged over Bluetooth. A contact can receive direct messages only after its ML-KEM key has been received.
3. Select a contact from the dropdown, type a message, and tap `↑`.
4. For group chat, switch to group mode via the `⋮` menu and set the **same room name and passphrase** on every phone. Use a passphrase; without one the room is not encrypted.
5. Open the `⋮` menu to verify a contact's fingerprint (compare it with your contact over a trusted channel, such as in person), change theme/language, copy the last message, or enable app lock.
6. Choose **Photo & color** in the `⋮` menu to pick an accent color and change or remove your profile photo. You can also tap your avatar in the header to change the photo, or long-press it to remove the photo.

## Build from source

The APK is built automatically by GitHub Actions (`.github/workflows/build.yml`), which also generates the Gradle project (including the Bouncy Castle `bcprov-jdk18on` dependency) and `AndroidManifest.xml`, from:

- `Contracts.kt` — constants, themes, accent colors, translations, and helpers
- `Core.kt` — cryptography (ECDH + ML-KEM hybrid, ECDSA, AES-GCM), storage, contacts, group mode, and Bluetooth RFCOMM relay
- `MeshService.kt` — foreground service keeping the Bluetooth mesh running
- `MainActivity.kt` — chat UI, dialogs, profile photo, permissions, and app lock

To run a build manually:

1. Open the **Actions** tab.
2. Select **Build MeshChat** and click **Run workflow** (or open the latest completed run).
3. Download `MeshChat.apk` from **Releases** or `meshchat-apk` under **Artifacts**.

### Signed releases

To publish signed release APKs, add these repository secrets under **Settings → Secrets and variables → Actions**:

- `KEYSTORE_BASE64` — your keystore file, base64-encoded
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS`
- `KEY_PASSWORD`

Without these secrets the workflow builds a debug APK. Never commit your keystore or its passwords to the repository, and keep a private backup: if you lose the key, existing users can no longer update in place.

## Limitations

- Phones must be paired first in Android Bluetooth settings.
- Range and throughput depend on classic Bluetooth RFCOMM connection stability between nearby devices.
- Direct messages use store-and-forward with a bounded in-memory packet cache and a TTL per message. Group messages are only delivered to directly connected phones and are not relayed further.
- Direct-message encryption is hybrid (ECDH + ML-KEM-768), so recorded messages stay protected even against a future quantum computer. Message signatures (ECDSA) and identity keys are **not** quantum-resistant yet, so a future quantum computer could forge signatures or impersonate an identity. Group encryption (AES-256-GCM with a PBKDF2 key) is considered quantum-resistant if the passphrase is long and hard to guess.
- The hybrid format makes packets about 1.5 KB larger, and the announcement of each contact carries a 1.2 KB ML-KEM public key.
- Group passphrases are kept in memory only and must be entered again after the app restarts. Anyone who knows the room name and passphrase can read and send messages in that room, and group senders are not authenticated.
- Contact names and ML-KEM keys are learned from unauthenticated announcements, so a name can be spoofed. Always rely on the fingerprint check (`VERIFY`), not the displayed name. A nearby phone can replace the ML-KEM key announced for a contact, which can make messages to that contact unreadable, but cannot reveal them because the ECDH part is still required.
- A very old message can be replayed once it has been evicted from the packet cache.
- Messages are only as private as the Bluetooth link allows: metadata such as which devices are nearby and when they connect is not hidden.
- Your profile photo stays on your own phone. It is stored in the app's private storage, is not sent to contacts, and is removed when you uninstall the app.
- Not audited. Treat it as an experiment.

## License

Released into the public domain under the Unlicense. See the [LICENSE](LICENSE) file.
