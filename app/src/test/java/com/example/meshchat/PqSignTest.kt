package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PqSignTest {
    private val data = "pesan".toByteArray()

    @Test
    fun signatureVerifiesOnlyWithTheRightKeyAndData() {
        val (priv, pub) = PqSign.newKeys()
        val other = PqSign.newKeys().second
        val sig = PqSign.sign(priv, data)
        assertEquals(PqSign.PUB_LEN, pub.size)
        assertEquals(PqSign.SIG_LEN, sig.size)
        assertTrue(PqSign.verify(pub, data, sig))
        assertFalse(PqSign.verify(other, data, sig))
        assertFalse(PqSign.verify(pub, "pesam".toByteArray(), sig))
        sig[10] = (sig[10].toInt() xor 1).toByte()
        assertFalse(PqSign.verify(pub, data, sig))
    }

    @Test
    fun aPinnedKeyMakesTheSignatureMandatory() {
        val (priv, pub) = PqSign.newKeys()
        assertTrue(PqSign.accepts(null, data, ByteArray(0)))
        assertFalse(PqSign.accepts(pub, data, ByteArray(0)))
        assertTrue(PqSign.accepts(pub, data, PqSign.sign(priv, data)))
    }
}
