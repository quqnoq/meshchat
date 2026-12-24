plugins {
    kotlin("jvm") version "1.9.24"
    application
}

java { toolchain { languageVersion.set(JavaLanguageVersion.of(17)) } }

// The encryption code is the phone's own, so both sides always match.
sourceSets {
    main {
        kotlin.srcDir("../app/src/main/java")
        kotlin.include(
            "Main.kt", "Vault.kt",
            "com/example/meshchat/Crypto.kt", "com/example/meshchat/Contracts.kt",
            "com/example/meshchat/Padding.kt", "com/example/meshchat/Pin.kt",
            "com/example/meshchat/PqSign.kt", "com/example/meshchat/GostLayer.kt",
            "com/example/meshchat/ExchangeLimits.kt"
        )
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.84")
    testImplementation("junit:junit:4.13.2")
}

application { mainClass.set("com.example.meshchat.desktop.MainKt") }
