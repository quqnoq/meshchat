plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Set by GitHub Actions when the signing secrets are available.
val keystorePath: String? = System.getenv("KEYSTORE_FILE")

android {
    namespace = "com.example.meshchat"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.example.meshchat"
        minSdk = 23
        targetSdk = 34
        versionCode = 3
        versionName = "1.5"
    }

    signingConfigs {
        if (!keystorePath.isNullOrEmpty()) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    // QR codes. Non-transitive with core 3.3.x keeps Android 6.0 (minSdk 23) working.
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") { isTransitive = false }
    implementation("com.google.zxing:core:3.3.3")
    implementation("androidx.core:core:1.13.1")
    testImplementation("junit:junit:4.13.2")
}
