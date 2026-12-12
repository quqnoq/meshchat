package com.example.meshchat

import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest
import org.bouncycastle.crypto.engines.GOST3412_2015Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GostLayerTest {
    private val key = ByteArray(32) { it.toByte() }
    private val aad = "room".toByteArray()

    @Test
    fun kuznyechikMatchesRfc7801() {
        val engine = GOST3412_2015Engine()
        engine.init(true, KeyParameter(hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")))
        val out = ByteArray(16)
        engine.processBlock(hex("1122334455667700ffeeddccbbaa9988"), 0, out, 0)
        assertArrayEquals(hex("7f679d90bebc24305a468d42b9d4edcd"), out)
    }

    @Test
    fun streebogMatchesRfc6986() {
        val message = "012345678901234567890123456789012345678901234567890123456789012".toByteArray()
        val digest = GOST3411_2012_256Digest()
        digest.update(message, 0, message.size)
        val out = ByteArray(32)
        digest.doFinal(out, 0)
        assertArrayEquals(hex("9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"), out)
    }

    @Test
    fun layerRoundTripsAndRejectsChanges() {
        val plain = ByteArray(300) { (it % 7).toByte() }
        val sealed = GostLayer.seal(key, aad, plain)
        assertArrayEquals(plain, GostLayer.open(key, aad, sealed))
        assertNull(GostLayer.open(key, "lain".toByteArray(), sealed))
        assertNull(GostLayer.open(ByteArray(32), aad, sealed))
        sealed[20] = (sealed[20].toInt() xor 1).toByte()
        assertNull(GostLayer.open(key, aad, sealed))
    }

    @Test
    fun dataWithoutTheLayerPassesThrough() {
        val plain = byteArrayOf(0, 91, 1, 2)
        assertArrayEquals(plain, GostLayer.open(key, aad, plain))
    }

    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
