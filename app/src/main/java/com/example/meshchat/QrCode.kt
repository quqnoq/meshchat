package com.example.meshchat

import java.security.MessageDigest

// The QR code holds the PIN and the SHA-256 of the ML-DSA key: "meshchat:PIN:HASH".
// Codes from older versions have only the PIN.
object QrCode {
    private const val PREFIX = "meshchat:"

    fun pqHash(pqPub: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(pqPub).joinToString("") { "%02x".format(it) }

    fun build(pin: String, pqPub: ByteArray): String = "$PREFIX$pin:${pqHash(pqPub)}"

    // Returns the PIN and the hash (null for an old code), or null if this is not our code.
    fun parse(code: String): Pair<String, String?>? {
        if (!code.startsWith(PREFIX)) return null
        val parts = code.removePrefix(PREFIX).split(":")
        if (parts.size > 2 || cleanPin(parts[0]).length != 12) return null
        val hash = parts.getOrNull(1)
        if (hash != null && !hash.matches(Regex("[0-9a-f]{64}"))) return null
        return parts[0] to hash
    }
}
