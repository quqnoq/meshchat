package com.example.meshchat

import java.security.MessageDigest
import java.security.SecureRandom

// Optional app password, stored only as an Argon2id hash with a random salt.
// It locks the screen of the app. It does not encrypt the keys.
object AppPassword {
    const val MIN_LENGTH = 8

    fun create(password: String): String {
        require(password.length >= MIN_LENGTH)
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        return hex(salt) + ":" + hex(derive(password, salt))
    }

    fun matches(password: String, stored: String): Boolean {
        val parts = stored.split(":")
        if (parts.size != 2 || parts[0].length != 32) return false
        val salt = ByteArray(16) { parts[0].substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        return MessageDigest.isEqual(hex(derive(password, salt)).toByteArray(), parts[1].toByteArray())
    }

    // No wait for the first 4 wrong tries, then 30 seconds, doubling up to 15 minutes.
    fun waitAfter(failures: Int): Long =
        if (failures < 5) 0L else minOf(30_000L shl minOf(failures - 5, 5), 900_000L)

    private fun derive(password: String, salt: ByteArray) =
        MeshCrypto.deriveArgon2id(password.toByteArray(Charsets.UTF_8), salt)

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
}
