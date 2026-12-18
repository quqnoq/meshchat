package com.example.meshchat

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PaddingTest {
    @Test
    fun differentLengthsShareOnePaddedSize() {
        for (length in listOf(0, 1, 17, 100, 254)) {
            assertEquals(256, Padding.frameText(ByteArray(length)).size)
        }
        assertEquals(512, Padding.frameText(ByteArray(255)).size)
    }

    @Test
    fun everySizeIsAMultipleOf256AndLargeEnough() {
        for (length in 0..6000) {
            val size = Padding.paddedSize(length)
            assertEquals(0, size % 256)
            assertEquals(true, size >= length && size > 0)
        }
    }

    @Test
    fun textIsRestoredExactly() {
        for (length in listOf(0, 1, 254, 255, 510, 4000)) {
            val text = ByteArray(length) { (it % 251).toByte() }
            assertArrayEquals(text, Padding.unframeText(Padding.frameText(text)))
        }
        // Zero bytes that belong to the message are not mistaken for padding.
        val zeros = byteArrayOf(65, 0, 0)
        assertArrayEquals(zeros, Padding.unframeText(Padding.frameText(zeros)))
    }

    @Test
    fun directPaddingKeepsTheOriginalPrefix() {
        val data = ByteArray(300) { 7 }
        val padded = Padding.pad(data)
        assertEquals(512, padded.size)
        assertArrayEquals(data, padded.copyOf(300))
        // Everything between 4097 and 8192 bytes shares one size.
        assertEquals(8192, Padding.pad(ByteArray(4097)).size)
        assertEquals(8192, Padding.pad(ByteArray(7500)).size)
        assertEquals(8192, Padding.pad(ByteArray(8192)).size)
        // Sealed messages (up to about 8.9 KB inside) share one size too.
        assertEquals(9216, Padding.pad(ByteArray(8193)).size)
        assertEquals(9216, Padding.pad(ByteArray(8900)).size)
        // Above the largest fixed size it rounds up to the next multiple of 256.
        assertEquals(9472, Padding.pad(ByteArray(9217)).size)
    }

    @Test
    fun malformedFramesAreRejected() {
        assertNull(Padding.unframeText(ByteArray(1)))
        assertNull(Padding.unframeText(byteArrayOf(1, 0, 5)))
    }
}
