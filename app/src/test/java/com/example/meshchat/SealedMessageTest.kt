package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class SealedMessageTest {
    @Test
    fun rightKeyOpensTheMessage() {
        val s = MeshCrypto.seal("halo 👋")
        assertEquals("halo 👋", MeshCrypto.unseal(s.id, s.key, s.blob))
    }

    @Test
    fun blobDoesNotContainThePlainText() {
        val s = MeshCrypto.seal("rahasia rahasia rahasia")
        assertFalse(String(s.blob, Charsets.ISO_8859_1).contains("rahasia"))
    }

    @Test
    fun wrongKeyDoesNotOpen() {
        val s = MeshCrypto.seal("halo")
        val other = MeshCrypto.seal("halo")
        assertNull(MeshCrypto.unseal(s.id, other.key, s.blob))
    }

    @Test
    fun blobIsBoundToItsPacketId() {
        val s = MeshCrypto.seal("halo")
        val otherId = ByteArray(s.id.size) { (s.id[it].toInt() xor 1).toByte() }
        assertNull(MeshCrypto.unseal(otherId, s.key, s.blob))
    }

    @Test
    fun changedBlobIsRejected() {
        val s = MeshCrypto.seal("halo")
        val bad = s.blob.copyOf()
        bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 1).toByte()
        assertNull(MeshCrypto.unseal(s.id, s.key, bad))
        assertNull(MeshCrypto.unseal(s.id, s.key, ByteArray(10)))
    }

    @Test
    fun everyMessageGetsAFreshKeyAndId() {
        val a = MeshCrypto.seal("sama")
        val b = MeshCrypto.seal("sama")
        assertFalse(a.key.contentEquals(b.key))
        assertFalse(a.id.contentEquals(b.id))
        assertFalse(a.blob.contentEquals(b.blob))
        assertNotNull(MeshCrypto.unseal(a.id, a.key, a.blob))
    }

    @Test
    fun shortAndLongMessagesGiveACodeOfTheSameLength() {
        val short = MeshCrypto.seal("y")
        val longer = MeshCrypto.seal("a".repeat(200))
        assertEquals(short.blob.size, longer.blob.size)
        assertEquals(true, short.blob.size >= 256)
        assertEquals("y", MeshCrypto.unseal(short.id, short.key, short.blob))
        assertEquals("a".repeat(200), MeshCrypto.unseal(longer.id, longer.key, longer.blob))
    }
}
