# Changelog

All notable changes to MeshChat are listed here. The newest entry is first.
Each build from `main` is published as the `latest` release; this file records
the notable changes between builds.

## Unreleased

## 1.6

- Version in `app/build.gradle.kts` (`versionName 1.6`, `versionCode 4`).

### Fixed

- Menus, dialogs and notices that stayed in English now follow the Indonesian
  language setting.
- Text that was always Indonesian now follows the language setting and is shown
  in English otherwise.

### Changed

- English is the default language. A language already chosen in the app is kept.

### Added

- Daily forward secrecy: epoch keys (EC P-256, ML-KEM-768 and ML-KEM-1024) are
  made every 24 hours, announced in a signed `EPOCH` frame (ECDSA and
  ML-DSA-65) and deleted 43 hours after creation. On by default; the menu item
  "Forward secrecy (daily keys)" turns it off. (#29)

- The verify dialog now also shows the SHA-256 fingerprint of the contact's
  ML-DSA key (and your own), to be compared like the EC fingerprint. It says
  when the key has not been received yet.

### Security

- A single line that takes more than 15 seconds to arrive is now cut off, so a
  slow-drip peer can no longer hold a connection slot for the whole 60 s.
- Every peer address has its own budget for new packets (burst of 64, then
  2 per second) on top of the shared one, so one flooding peer cannot use up the
  shared budget. Catching up on a full relay queue from one peer takes longer
  than before (about a minute and a half instead of half a minute).

- Packets in the relay queue are dropped after 13 hours. Phones refuse
  messages older than 12 hours, so older packets were only taking space and
  being offered to every phone that connected, until 256 newer ones pushed them
  out.

### Changed

- The duplicate-packet memory now holds up to 2048 entries for both direct and
  group messages and survives an app restart. Only the SHA-256 of each packet
  and the hour it was seen are stored, for 13 hours.

### Documentation

- README: added "How to use", "Documentation" and "License" sections and the
  forward secrecy feature.
- Brought `architecture.md`, `relay.md`, `building.md`, `security.md` and
  `forward-secrecy-design.md` in line with the code.

## 1.5

- Version in `app/build.gradle.kts` (`versionName 1.5`, `versionCode 3`).
  Earlier history is in the git log.
