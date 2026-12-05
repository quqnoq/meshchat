package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoTest {
    private val alice = MeshCrypto.newKeys()
    private val bob = MeshCrypto.newKeys()
    private val bobKem = MeshCrypto.newKemKeys()

    private fun packet(text: String) = MeshCrypto.wrap(
        text, bob.public.encoded, bobKem.second.encoded, alice.private, alice.public.encoded
    )

    @Test
    fun directMessageRoundTrip() {
        val msg = MeshCrypto.open(packet("halo"), bob.private, bobKem.first, bob.public.encoded)
        assertNotNull(msg)
        assertEquals("halo", msg!!.text)
        assertEquals(b64(alice.public.encoded), b64(msg.senderDer))
    }

    // Identity keys are saved as raw bytes; they must load again after a restart.
    @Test
    fun savedKemKeyReloads() {
        val savedPriv = bobKem.first.encoded
        val savedPub = bobKem.second.encoded
        assertEquals(2400, savedPriv.size)
        assertEquals(MeshCrypto.KEM_PUB_LEN, savedPub.size)
        val p = MeshCrypto.wrap("halo", bob.public.encoded, savedPub, alice.private, alice.public.encoded)
        val msg = MeshCrypto.open(p, bob.private, MeshCrypto.kemPrivFromBytes(savedPriv), bob.public.encoded)
        assertEquals("halo", msg!!.text)
    }

    @Test
    fun wrongRecipientCannotOpen() {
        val eve = MeshCrypto.newKeys()
        assertNull(MeshCrypto.open(packet("halo"), eve.private, bobKem.first, eve.public.encoded))
    }

    @Test
    fun announcementTimestampIsSigned() {
        val ec = alice.public.encoded
        val kem = bobKem.second.encoded
        val sig = MeshCrypto.signPub(alice.private, "Alice", ec, kem, 100L)
        assertTrue(MeshCrypto.verifyPub("Alice", ec, kem, 100L, sig))
        assertFalse(MeshCrypto.verifyPub("Alice", ec, kem, 101L, sig))
    }

    @Test
    fun groupRoundTripAndRoomBinding() {
        val key = MeshCrypto.deriveGroupKey("room", "rahasia123")
        val blob = MeshCrypto.groupSeal(key, "room", "halo")
        assertEquals("halo", MeshCrypto.groupOpen(key, "room", blob))
        assertNull(MeshCrypto.groupOpen(key, "other", blob))
    }

    @Test
    fun onlyCanonicalBase64IsAccepted() {
        val good = b64(byteArrayOf(1))
        assertEquals("AQ==", good)
        assertTrue(isCanonicalB64(good))
        assertFalse(isCanonicalB64("AQ"))
        assertFalse(isCanonicalB64("AR=="))
        assertFalse(isCanonicalB64("AQ= ="))
        assertFalse(isCanonicalB64(""))
    }

    @Test
    fun shortIdsDifferBetweenKeys() {
        val ids = (1..600).map { fpShort(b64(MeshCrypto.newKeys().public.encoded)) }
        assertEquals(ids.size, ids.toSet().size)
        assertEquals(19, ids.first().length)
        assertNotEquals("-", ids.first())
    }

    @Test
    fun shortIdIsPrefixOfFingerprint() {
        val key = b64(alice.public.encoded)
        assertEquals(fpFull(sha256(alice.public.encoded)), fingerprint(key))
        assertTrue(fingerprint(key).startsWith(fpShort(key)))
    }

    @Test
    fun namesCannotImitateTheVerifiedMark() {
        assertEquals("Budi abcd", displayName("Budi ✓[abcd]"))
    }

    @Test
    fun replayCacheSurvivesRestartAndExpires() {
        val first = ReplayCache(10, 1000)
        assertTrue(first.firstSeen("a", now = 0))
        assertFalse(first.firstSeen("a", now = 500))
        val second = ReplayCache(10, 1000)
        second.restore(first.export(), now = 500)
        assertFalse(second.firstSeen("a", now = 600))
        assertTrue(second.firstSeen("a", now = 2000))
    }
}
