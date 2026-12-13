package com.example.meshchat

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ChaCha20Poly1305SuiteTest {
    @Test
    fun argon2idIsDeterministicForSaltAndSeparatesDifferentSalts() {
        val passphrase = "correct horse battery".toByteArray()
        val saltA = ByteArray(16) { it.toByte() }
        val saltB = ByteArray(16) { (it + 1).toByte() }

        val first = MeshCrypto.deriveArgon2id(passphrase, saltA)
        val repeated = MeshCrypto.deriveArgon2id(passphrase, saltA)
        val otherSalt = MeshCrypto.deriveArgon2id(passphrase, saltB)

        assertEquals(32, first.size)
        assertArrayEquals(first, repeated)
        assertFalse(first.contentEquals(otherSalt))
    }

    @Test
    fun matchesRfc8439AeadTestVector() {
        val key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val nonce = hex("070000004041424344454647")
        val aad = hex("50515253c0c1c2c3c4c5c6c7")
        val plaintext = (
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
                "for the future, sunscreen would be it."
            ).toByteArray()
        val expected = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
                "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
                "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
                "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        )

        assertArrayEquals(expected, ChaCha20Poly1305Suite.encrypt(key, nonce, aad, plaintext))
    }

    @Test
    fun encryptThenDecryptRoundTripsWithAssociatedData() {
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12) { (it + 32).toByte() }
        val aad = "meshchat-test-v3".toByteArray()
        val plaintext = "authenticated inner layer".toByteArray()

        val ciphertext = ChaCha20Poly1305Suite.encrypt(key, nonce, aad, plaintext)

        assertArrayEquals(plaintext, ChaCha20Poly1305Suite.decrypt(key, nonce, aad, ciphertext))
    }

    @Test
    fun tamperingWithAssociatedDataIsRejected() {
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12) { (it + 32).toByte() }
        val ciphertext = ChaCha20Poly1305Suite.encrypt(
            key, nonce, "original".toByteArray(), "message".toByteArray()
        )

        assertThrows(Exception::class.java) {
            ChaCha20Poly1305Suite.decrypt(key, nonce, "modified".toByteArray(), ciphertext)
        }
    }

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
