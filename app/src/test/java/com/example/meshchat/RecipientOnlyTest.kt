package com.example.meshchat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RecipientOnlyTest {
    @Test
    fun onlyTheRecipientCanOpenTheText() {
        val a = MeshCrypto.newKeys()
        val b = MeshCrypto.newKeys()
        val c = MeshCrypto.newKeys()
        val (bKem, bKemPub) = MeshCrypto.newKemKeys()
        val (cKem, _) = MeshCrypto.newKemKeys()

        val line = MeshCrypto.wrapVersioned(
            "halo B", b.public.encoded, bKemPub.encoded, a.private, a.public.encoded, 768
        )

        assertEquals("halo B", MeshCrypto.open(line, b.private, bKem, b.public.encoded)?.text)
        assertNull(MeshCrypto.open(line, c.private, cKem, c.public.encoded))
    }
}
