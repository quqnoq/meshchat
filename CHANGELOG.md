# Changelog

All notable changes to MeshChat are listed here. The newest entry is first.
Each build from `main` is published as the `latest` release; this file records
the notable changes between builds.

## Unreleased

### Added

- Daily forward secrecy: epoch keys (EC P-256, ML-KEM-768 and ML-KEM-1024) are
  made every 24 hours, announced in a signed `EPOCH` frame (ECDSA and
  ML-DSA-65) and deleted 43 hours after creation. On by default; the menu item
  "Forward secrecy (daily keys)" turns it off. (#29)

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
