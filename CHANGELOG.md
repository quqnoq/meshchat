# Changelog

## Unreleased

### Fixed

- An encrypted group no longer falls back to plaintext after an app restart.
- A draft message is kept when sending fails.
- The mesh is retried when you return to the app after turning Bluetooth on.
- Bluetooth server threads and sockets are closed properly.
- Denying the notification permission no longer blocks the mesh.
- The selected contact no longer shifts when the contact list changes.
- Long Bluetooth names no longer cause a contact to be rejected.

### Changed

- A warning is shown, and the sealed data is backed up, if a saved key cannot be opened.
- Updated GitHub Actions versions, the Gradle wrapper version and the documentation.
