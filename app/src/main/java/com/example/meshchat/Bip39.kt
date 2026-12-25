package com.example.meshchat

import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import javax.crypto.spec.SecretKeySpec
import javax.crypto.Mac

// BIP-39 recovery phrases, 12 words (128 bits of entropy).
object Bip39 {
    const val WORDS = 12

    fun generate(): List<String> =
        fromEntropy(ByteArray(16).also { SecureRandom().nextBytes(it) })

    fun fromEntropy(entropy: ByteArray): List<String> {
        require(entropy.size == 16) { "12 words need 16 bytes of entropy" }
        val check = MessageDigest.getInstance("SHA-256").digest(entropy)[0]
        val bits = (entropy + check).joinToString("") {
            (it.toInt() and 0xff).toString(2).padStart(8, '0')
        }
        return List(WORDS) { BIP39_WORDS[bits.substring(it * 11, it * 11 + 11).toInt(2)] }
    }

    fun parse(text: String): List<String> =
        text.lowercase(java.util.Locale.ROOT).split(Regex("\\s+")).filter { it.isNotEmpty() }

    // True when all words are in the list and the checksum matches.
    fun isValid(words: List<String>): Boolean {
        if (words.size != WORDS) return false
        val index = words.map { BIP39_WORDS.indexOf(it) }
        if (index.any { it < 0 }) return false
        val bits = index.joinToString("") { it.toString(2).padStart(11, '0') }
        val entropy = ByteArray(16) { bits.substring(it * 8, it * 8 + 8).toInt(2).toByte() }
        return fromEntropy(entropy) == words
    }

    // PBKDF2-HMAC-SHA512, 2048 rounds, as in BIP-39. Written out because
    // Android has no PBKDF2WithHmacSHA512 before API 26 and minSdk is 23.
    // The optional BIP-39 passphrase is not used.
    fun seed(words: List<String>, passphrase: String = ""): ByteArray {
        val password = nfkd(words.joinToString(" "))
        val salt = nfkd("mnemonic$passphrase")
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(password, "HmacSHA512"))
        mac.update(salt)
        var u = mac.doFinal(byteArrayOf(0, 0, 0, 1))
        val out = u.copyOf()
        repeat(2047) {
            u = mac.doFinal(u)
            for (i in out.indices) out[i] = (out[i].toInt() xor u[i].toInt()).toByte()
        }
        return out
    }

    private fun nfkd(s: String) =
        Normalizer.normalize(s, Normalizer.Form.NFKD).toByteArray(Charsets.UTF_8)
}
