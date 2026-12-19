package com.example.meshchat

import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EpochKeysTest {
    private class Person {
        val ec = MeshCrypto.newKeys()
        val kem = MeshCrypto.newKemKeys()
        val kem1024 = MeshCrypto.newKemKeys(MLKEMParameters.ml_kem_1024)
        val der: ByteArray = ec.public.encoded
    }

    private fun send(
        text: String, to: Person, from: Person, kemVersion: Int, epoch: EpochKeys?
    ): String = MeshCrypto.wrapVersioned(
        text, to.der,
        when {
            epoch == null && kemVersion == 768 -> to.kem.second.encoded
            epoch == null -> to.kem1024.second.encoded
            kemVersion == 768 -> epoch.kemPub
            else -> epoch.kem1024Pub
        },
        from.ec.private, from.der, kemVersion,
        recipEcdhDer = epoch?.ecPubDer ?: to.der
    )

    private fun openWithIdentity(line: String, me: Person) =
        MeshCrypto.open(line, me.ec.private, me.kem.first, me.der, me.kem1024.first)

    private fun openWithEpoch(line: String, me: Person, e: EpochKeys) =
        MeshCrypto.open(line, e.ecPriv, e.kemPriv, me.der, e.kem1024Priv)

    @Test
    fun epochMessageCannotBeOpenedWithLongTermKeys() {
        for (kemVersion in listOf(768, 1024)) {
            val alice = Person()
            val bob = Person()
            val epoch = EpochKeys.create(System.currentTimeMillis())
            val line = send("hello $kemVersion", bob, alice, kemVersion, epoch)
            // Stealing Bob's identity keys later does not open it...
            assertNull(openWithIdentity(line, bob))
            // ...only the epoch keys do, and they are deleted after a day and a bit.
            val opened = openWithEpoch(line, bob, epoch)
            assertNotNull(opened)
            assertEquals("hello $kemVersion", opened!!.text)
            assertArrayEquals(alice.der, opened.senderDer)
        }
    }

    @Test
    fun messageToEpochKeyOfAnotherDayIsNotOpened() {
        val alice = Person()
        val bob = Person()
        val today = EpochKeys.create(System.currentTimeMillis())
        val yesterday = EpochKeys.create(System.currentTimeMillis() - EpochKeys.DAY_MS)
        val line = send("hi", bob, alice, 768, today)
        assertNull(openWithEpoch(line, bob, yesterday))
        assertNotNull(openWithEpoch(line, bob, today))
    }

    @Test
    fun longTermMessagesStillWork() {
        val alice = Person()
        val bob = Person()
        val line = send("old format", bob, alice, 768, null)
        assertEquals("old format", openWithIdentity(line, bob)?.text)
        val epoch = EpochKeys.create(System.currentTimeMillis())
        assertNull(openWithEpoch(line, bob, epoch))
    }

    @Test
    fun restoredKeysOpenMessages() {
        val alice = Person()
        val bob = Person()
        val e = EpochKeys.create(1_000L)
        val back = EpochKeys.restore(
            e.createdMs, e.rawEc(), e.ecPubDer, e.rawKem(), e.kemPub, e.rawKem1024(), e.kem1024Pub
        )
        val line = send("restored", bob, alice, 768, e)
        assertEquals("restored", openWithEpoch(line, bob, back)?.text)
    }

    @Test
    fun lifetimeRules() {
        val t = 1_000_000_000_000L
        assertTrue(EpochKeys.usable(t, t))
        assertTrue(EpochKeys.usable(t, t + EpochKeys.USE_MAX_MS - 1))
        assertFalse(EpochKeys.usable(t, t + EpochKeys.USE_MAX_MS))
        assertFalse(EpochKeys.usable(t + 11 * 60 * 1000, t)) // announced from the future
        assertFalse(EpochKeys.expired(t, t + EpochKeys.KEEP_MS - 1))
        assertTrue(EpochKeys.expired(t, t + EpochKeys.KEEP_MS))
        // A key is deleted only after the last message made for it can no longer be accepted:
        // used for up to USE_MAX_MS, then up to 12 hours in transit.
        assertTrue(EpochKeys.KEEP_MS >= EpochKeys.USE_MAX_MS + 12L * 60 * 60 * 1000)
    }

    @Test
    fun announcementInputCoversEveryField() {
        val a = Person()
        val e = EpochKeys.create(5L)
        val base = EpochKeys.announceInput(a.der, e.createdMs, e.ecPubDer, e.kemPub, e.kem1024Pub)
        val other = EpochKeys.create(5L)
        assertFalse(base.contentEquals(EpochKeys.announceInput(Person().der, e.createdMs, e.ecPubDer, e.kemPub, e.kem1024Pub)))
        assertFalse(base.contentEquals(EpochKeys.announceInput(a.der, 6L, e.ecPubDer, e.kemPub, e.kem1024Pub)))
        assertFalse(base.contentEquals(EpochKeys.announceInput(a.der, 5L, other.ecPubDer, e.kemPub, e.kem1024Pub)))
        assertFalse(base.contentEquals(EpochKeys.announceInput(a.der, 5L, e.ecPubDer, other.kemPub, e.kem1024Pub)))
        assertFalse(base.contentEquals(EpochKeys.announceInput(a.der, 5L, e.ecPubDer, e.kemPub, other.kem1024Pub)))
    }
}
