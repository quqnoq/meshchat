# Building

## Via GitHub Actions (supported way)

Every push runs `.github/workflows/build.yml`, which generates the Gradle
project, `AndroidManifest.xml` and launcher icons, builds a debug APK and
publishes it as the **latest** release.

| Setting | Value |
|---|---|
| Android Gradle Plugin | 8.5.2 |
| Kotlin | 1.9.24 |
| Gradle | 8.7 |
| JDK | 17 |
| minSdk / targetSdk | 23 / 34 |
| Crypto library | BouncyCastle 1.80 |

## Locally

The repository contains only the sources (`app/src/main/java`, `res`) and
assets. Gradle files and the manifest are generated inside `build.yml`, so
a plain checkout is not yet buildable in Android Studio.
To build locally, copy the generated files from the workflow, or wait for
them to be committed to the repository.

## Installing

1. Download `MeshChat.apk` from the latest release.
2. Allow installation from unknown sources for your browser or file manager.
3. Install on each device that should join the mesh.

> Debug builds are signed with a temporary key. Updating over an older
> install may require uninstalling it first.
