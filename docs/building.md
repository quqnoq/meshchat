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
| Crypto library | Bouncy Castle `bcprov-jdk18on` (ML-KEM, ML-DSA) |
| QR codes | ZXing (`zxing-android-embedded`, `zxing:core`) |
| JDK | 17 |
| Gradle | 8.7 (as used by the workflow) |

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

Requirements: JDK 17, the Android SDK (platform 34) and Gradle 8.7. The
repository does not include the Gradle wrapper (`gradlew`), so use an
installed Gradle, as the workflow does.

```bash
gradle testDebugUnitTest   # unit tests
gradle assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

The launcher icons are not committed (`app/src/main/res/mipmap-*/` is in
`.gitignore`). The workflow generates them from `assets/icon-512.png` with
ImageMagick before building. For a local build, create
`ic_launcher.png` in `mipmap-mdpi` (48 px), `mipmap-hdpi` (72 px),
`mipmap-xhdpi` (96 px), `mipmap-xxhdpi` (144 px) and `mipmap-xxxhdpi`
(192 px) in the same way, or the build can fail on the missing resource.

## Installing

1. Download `MeshChat.apk` from the latest release.
2. Compare its SHA-256 with the value in the release notes.
3. Allow installation from unknown sources for your browser or file manager.
4. Install on each device that should join the mesh. Devices should run the
   same version; newer protocol options only work between phones that both
   support them.
