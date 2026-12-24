package com.example.meshchat.desktop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class VaultTest {
    @get:Rule
    val dir = TemporaryFolder()

    private fun vault(n: String) = Vault.create(File(dir.root, n), "kata-sandi-$n-panjang", n)

    @Test
    fun onlyTheRecipientOpensAndOnlyOnce() {
        val a = vault("a")
        val b = vault("b")
        val c = vault("c")
        val locked = a.lock("halo B", a.addContact(b.keyCard())!!)

        assertNull(c.open(locked))
        assertEquals("halo B", b.open(locked)?.text)
        val again = Vault.unlock(File(dir.root, "b"), "kata-sandi-b-panjang")
        assertThrows(IllegalStateException::class.java) { again.open(locked) }
    }

    @Test
    fun wrongPasswordDoesNotOpenTheFile() {
        vault("a")
        assertThrows(Exception::class.java) { Vault.unlock(File(dir.root, "a"), "salah-sekali-123") }
    }
}
