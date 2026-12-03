# Building

## Via GitHub Actions

Every push builds a debug APK through `.github/workflows/build.yml` and
publishes it as the **latest** release.

## Locally

Requirements: JDK 17, Android SDK.

```bash
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

<!-- TODO: this only works once Gradle files (build.gradle.kts,
     settings.gradle.kts, gradle wrapper) and AndroidManifest.xml are in
     the repository. Update this page when they are added. -->

## Installing

1. Download the APK from the latest release.
2. Allow installation from unknown sources for your browser or file manager.
3. Install it on each device that should join the mesh.
