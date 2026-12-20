package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FingerprintTest {
    @Test
    fun noKeyShowsADash() {
        assertEquals("-", fpPq(null))
        assertEquals("-", fpPq(ByteArray(0)))
    }

    @Test
    fun theFingerprintIsASha256InGroupsOfFourHexDigits() {
        val fp = fpPq(ByteArray(PqSign.PUB_LEN) { it.toByte() })
        val groups = fp.split(" ")
        assertEquals(16, groups.size)
        assertTrue(groups.all { it.length == 4 && it.all { ch -> ch in "0123456789abcdef" } })
    }

    @Test
    fun theSameKeyAlwaysGivesTheSameFingerprint() {
        val a = ByteArray(PqSign.PUB_LEN) { (it * 7).toByte() }
        assertEquals(fpPq(a), fpPq(a.copyOf()))
    }

    @Test
    fun changingOneByteOfTheKeyChangesTheFingerprint() {
        val a = ByteArray(PqSign.PUB_LEN) { (it * 7).toByte() }
        val b = a.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertNotEquals(fpPq(a), fpPq(b))
    }

    @Test
    fun aRealMlDsaKeyHasAFingerprint() {
        val (_, pub) = PqSign.newKeys()
        assertEquals(PqSign.PUB_LEN, pub.size)
        assertNotEquals("-", fpPq(pub))
    }
}
