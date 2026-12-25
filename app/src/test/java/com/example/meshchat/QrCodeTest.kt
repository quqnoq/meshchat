package com.example.meshchat

import org.junit.Assert.*
import org.junit.Test

class QrCodeTest {
    @Test
    fun carriesPinAndKeyHash() {
        val key = ByteArray(32) { it.toByte() }
        val parsed = QrCode.parse(QrCode.build("ABCD-EFGH-JKMN", key))
        assertEquals("ABCD-EFGH-JKMN" to QrCode.pqHash(key), parsed)
    }

    @Test
    fun acceptsOldCodesAndRejectsOthers() {
        assertEquals("ABCD-EFGH-JKMN" to null, QrCode.parse("meshchat:ABCD-EFGH-JKMN"))
        assertNull(QrCode.parse("https://example.com"))
        assertNull(QrCode.parse("meshchat:ABCD"))
        assertNull(QrCode.parse("meshchat:ABCD-EFGH-JKMN:rusak"))
    }
}
