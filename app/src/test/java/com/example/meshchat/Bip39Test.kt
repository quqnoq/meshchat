package com.example.meshchat

import org.junit.Assert.*
import org.junit.Test

class Bip39Test {
    private val zero = Bip39.parse("abandon ".repeat(11) + "about")

    @Test
    fun matchesTheOfficialVector() {
        assertEquals(zero, Bip39.fromEntropy(ByteArray(16)))
        val hex = Bip39.seed(zero, "TREZOR").joinToString("") { "%02x".format(it) }
        assertTrue(hex.startsWith("c55257c360c07c72029aebc1b53c05ed"))
    }

    @Test
    fun rejectsBadPhrases() {
        assertEquals(2048, BIP39_WORDS.size)
        assertTrue(Bip39.isValid(Bip39.generate()))
        assertFalse(Bip39.isValid(Bip39.parse("abandon ".repeat(12))))
        assertFalse(Bip39.isValid(zero.dropLast(1)))
        assertFalse(Bip39.isValid(zero.dropLast(1) + "bukankata"))
    }

    @Test
    fun samePhraseGivesSameKeys() {
        val a = SeedIdentity.derive(Bip39.seed(zero))
        val b = SeedIdentity.derive(Bip39.seed(zero))
        val c = SeedIdentity.derive(Bip39.seed(Bip39.generate()))
        assertArrayEquals(a.ecPub, b.ecPub)
        assertArrayEquals(a.kemPub, b.kemPub)
        assertArrayEquals(a.kem1024Pub, b.kem1024Pub)
        assertArrayEquals(a.pqPub, b.pqPub)
        assertFalse(a.ecPub.contentEquals(c.ecPub))
        val data = "halo".toByteArray()
        assertTrue(PqSign.verify(a.pqPub, data, PqSign.sign(a.pqPriv, data)))
    }
}
