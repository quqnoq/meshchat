# Changelog

## 2.0

**Not compatible with 1.x:** update all phones. Verify contacts again.

- Fingerprints of both sides are now comparable (SHA-256 of the public key).
- Short IDs are 64 bits of the fingerprint (before: only 256 values).
- Encrypted rooms no longer fall back to plaintext after a restart.
- Message text is kept when sending fails.
- Replay protection covers re-encoded packets and survives restarts.
- A saved identity key is never silently replaced.
- Contact announcements are timestamped; old ones are ignored.
- The selected recipient can no longer shift when the contact list changes.
- Bluetooth server is closed properly and recovers when Bluetooth returns.
- A group passphrase can be removed with the "No encryption" option.
- Fixed chat bubbles showing only the first few characters of a message.
- New "Chat appearance" screen: text size, bubble shape, message time, theme,
  color and photo, with a live preview.
- Added unit tests.
- Updated Android Gradle Plugin 9.5.3, Kotlin 2.4.21, Gradle 9.6.0 and
  Bouncy Castle 1.87.
