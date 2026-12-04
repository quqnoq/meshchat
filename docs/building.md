# Building

## Via GitHub Actions (supported way)

Every push runs `.github/workflows/build.yml`, builds the APK and publishes
it as the **latest** release. The release notes say which kind of APK it is:

| Kind | When | Updating over an old install |
|---|---|---|
| Signed release APK | The signing secrets are set (see below) | Works, data is kept |
| Debug APK | No signing secrets | Fails: uninstall the old app first |

The release notes also contain the SHA-256 checksum of the APK.

## Build settings

| Setting | Value |
|---|---|
| minSdk / compileSdk | 23 / 34 |
| Language | Kotlin |
| Crypto library | Bouncy Castle `bcprov-jdk18on` (ML-KEM) |
| JDK | 17 |

Exact plugin and library versions are in `build.gradle.kts`,
`app/build.gradle.kts` and `gradle.properties`.

## Signing secrets

To publish signed APKs, add these repository secrets under
**Settings → Secrets and variables → Actions**:

- `KEYSTORE_BASE64`: the keystore file, base64-encoded
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS`
- `KEY_PASSWORD`

Never commit the keystore or its passwords. Keep a private backup: if the
key is lost, existing users can no longer update in place.

## Locally

Requirements: JDK 17 and the Android SDK (platform 34).

```bash
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

<!-- TODO: confirm that app/build.gradle.kts and
     app/src/main/AndroidManifest.xml are committed, otherwise the local
     build will fail. -->

## Installing

1. Download `MeshChat.apk` from the latest release.
2. Compare its SHA-256 with the value in the release notes.
3. Allow installation from unknown sources for your browser or file manager.
4. Install on each device that should join the mesh. All devices must run
   the same version.
