package com.example.meshchat

// Length hiding: plaintext is rounded up to a fixed size BEFORE encryption.
// Every size is a multiple of 256; few large steps reveal less than many small ones.
// A direct message already carries about 3.5 KB of keys and signatures, so most real
// messages land above 4096. 8192 covers the largest allowed message (MAX_BYTES), so all
// normal messages look alike on the air. Only sealed bodies can go beyond it.
object Padding {
    private const val STEP = 256
    private val SIZES = intArrayOf(256, 512, 2048, 4096, 8192)

    fun paddedSize(length: Int): Int =
        SIZES.firstOrNull { it >= length } ?: ((length + STEP - 1) / STEP * STEP)

    // For direct messages. Their fields are length-prefixed, so the trailing zeros are
    // never read, by this version or by older ones.
    fun pad(data: ByteArray): ByteArray = data.copyOf(paddedSize(data.size))

    // For group text, which has no length of its own: [2-byte length][text][zeros].
    fun frameText(text: ByteArray): ByteArray {
        require(text.size <= 0xFFFF)
        val out = ByteArray(paddedSize(text.size + 2))
        out[0] = (text.size shr 8).toByte()
        out[1] = text.size.toByte()
        text.copyInto(out, 2)
        return out
    }

    // Returns the text without padding, or null if the frame is malformed.
    fun unframeText(framed: ByteArray): ByteArray? {
        if (framed.size < 2) return null
        val length = ((framed[0].toInt() and 0xFF) shl 8) or (framed[1].toInt() and 0xFF)
        if (length > framed.size - 2) return null
        return framed.copyOfRange(2, 2 + length)
    }
}
