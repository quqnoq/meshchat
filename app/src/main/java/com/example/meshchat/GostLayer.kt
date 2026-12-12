package com.example.meshchat

import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest
import org.bouncycastle.crypto.engines.GOST3412_2015Engine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.SICBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import java.security.MessageDigest
import java.security.SecureRandom

// Optional inner layer: Kuznyechik (RFC 7801) in CTR mode, then HMAC-Streebog-256
// (encrypt-then-MAC). It sits inside AES-GCM and never replaces it.
//
// Layered form: [0x47][12-byte nonce][ciphertext][32-byte tag]. Unlayered plaintext
// starts with the high byte of a small length, so it can never start with 0x47.
object GostLayer {
    private const val MARKER: Byte = 0x47
    private const val NONCE = 12
    private const val TAG = 32

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = HMac(GOST3411_2012_256Digest())
        mac.init(KeyParameter(key))
        mac.update(data, 0, data.size)
        return ByteArray(TAG).also { mac.doFinal(it, 0) }
    }

    private fun ctr(key: ByteArray, nonce: ByteArray, input: ByteArray): ByteArray {
        val encKey = hmac(key, "meshchat-gost-enc".toByteArray())
        val cipher = SICBlockCipher.newInstance(GOST3412_2015Engine())
        // The last 4 bytes of the 16-byte IV are the block counter.
        cipher.init(true, ParametersWithIV(KeyParameter(encKey), nonce.copyOf(16)))
        val out = ByteArray(input.size)
        cipher.processBytes(input, 0, input.size, out, 0)
        encKey.fill(0)
        return out
    }

    private fun tag(key: ByteArray, nonce: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray {
        val macKey = hmac(key, "meshchat-gost-mac".toByteArray())
        val length = byteArrayOf((aad.size shr 8).toByte(), aad.size.toByte())
        val result = hmac(macKey, nonce + length + aad + ct)
        macKey.fill(0)
        return result
    }

    fun seal(key: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        require(key.size == 32)
        val nonce = ByteArray(NONCE).also { SecureRandom().nextBytes(it) }
        val ct = ctr(key, nonce, plain)
        return byteArrayOf(MARKER) + nonce + ct + tag(key, nonce, aad, ct)
    }

    // Data without the layer is returned as is; a damaged layer gives null.
    fun open(key: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? {
        if (data.isEmpty() || data[0] != MARKER) return data
        if (data.size < 1 + NONCE + TAG) return null
        val nonce = data.copyOfRange(1, 1 + NONCE)
        val ct = data.copyOfRange(1 + NONCE, data.size - TAG)
        val expected = tag(key, nonce, aad, ct)
        if (!MessageDigest.isEqual(expected, data.copyOfRange(data.size - TAG, data.size))) return null
        return ctr(key, nonce, ct)
    }
}
