package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class GroupPaddingTest {
    private val room = "mesh-room"
    private val pass = "correct horse battery"

    @Test
    fun encryptedSizeDoesNotDependOnMessageLength() {
        for (double in listOf(false, true)) {
            val sizes = listOf("a", "halo semua", "x".repeat(200)).map { text ->
                val sealed = MeshCrypto.groupSealArgon2Raw(room, pass, text, double)
                assertEquals(text, MeshCrypto.groupOpenArgon2Raw(room, pass, sealed, double, true))
                sealed.size
            }
            assertEquals(1, sizes.toSet().size)
        }
    }

    @Test
    fun kuznyechikLayerRoundTripsAndKeepsOneSize() {
        for (double in listOf(false, true)) {
            val sizes = listOf("a", "x".repeat(200)).map { text ->
                val sealed = MeshCrypto.groupSealArgon2Raw(room, pass, text, double, true)
                assertEquals(text, MeshCrypto.groupOpenArgon2Raw(room, pass, sealed, double, true))
                sealed.size
            }
            assertEquals(1, sizes.toSet().size)
        }
    }

    // Builds a body the way released versions did (no padding) and opens it.
    @Test
    fun unpaddedOldFormatIsStillReadable() {
        val text = "pesan lama"
        val salt = ByteArray(16) { it.toByte() }
        val iv = ByteArray(12) { (it + 1).toByte() }
        val key = MeshCrypto.deriveArgon2id(pass.toByteArray(), salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(room.toByteArray())
        val old = salt + iv + cipher.doFinal(text.toByteArray())

        assertEquals(text, MeshCrypto.groupOpenArgon2Raw(room, pass, old, false, false))
    }
}
