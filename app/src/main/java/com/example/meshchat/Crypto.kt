package com.example.meshchat

import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// This file has no Android dependency, so it can be unit tested on the JVM.

data class IdentityBundle(
    val priv: PrivateKey,
    val pubDer: ByteArray,
    val bundle: ByteArray,
    val kemPriv: MLKEMPrivateKeyParameters,
    val kemPub: ByteArray
)

// Result of opening a direct message whose signature is valid.
class DirectMsg(val text: String, val senderDer: ByteArray, val ts: Long)

object MeshCrypto {
    // OWASP's current recommendation for PBKDF2-HMAC-SHA256 is 600,000 iterations.
    // The first key derivation for a room can take a few seconds on slow phones.
    private const val GROUP_PBKDF2_ITER = 600_000
    private const val MSG_SIG_TAG = "meshchat-msg-v2"

    // Direct packet ID length (bytes) and the accepted age window for direct
    // messages. The timestamp is signed, so a recorded packet cannot be replayed
    // outside this window; inside it, the dedupe cache rejects repeats.
    const val PKT_ID_LEN = 8
    const val MAX_AGE_MS = 12L * 60 * 60 * 1000
    const val MAX_FUTURE_MS = 10L * 60 * 1000
    private const val PUB_SIG_TAG = "meshchat-pub-v2"
    private const val GRP_SIG_TAG = "meshchat-grp-v2"

    // ML-KEM-768 sizes (FIPS 203).
    const val KEM_PUB_LEN = 1184
    const val KEM_CT_LEN = 1088

    fun newKeys(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    // ---------- ML-KEM ----------

    fun newKemKeys(): Pair<MLKEMPrivateKeyParameters, MLKEMPublicKeyParameters> {
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val kp = gen.generateKeyPair()
        return Pair(
            kp.private as MLKEMPrivateKeyParameters,
            kp.public as MLKEMPublicKeyParameters
        )
    }

    fun kemPrivFromBytes(b: ByteArray): MLKEMPrivateKeyParameters =
        MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, b)

    fun kemPubFromBytes(b: ByteArray): MLKEMPublicKeyParameters =
        MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, b)

    // ---------- PUB and GRP frame signatures ----------

    private fun pubSigInput(name: String, ecDer: ByteArray, kemPub: ByteArray, ts: Long): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, PUB_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, name.toByteArray(Charsets.UTF_8))
        putBlock(out, ecDer)
        putBlock(out, kemPub)
        putBlock(out, longToBytes(ts))
        return out.toByteArray()
    }

    private fun grpSigInput(senderDer: ByteArray, room: String, body: String, ts: Long): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, GRP_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, senderDer)
        putBlock(out, room.toByteArray(Charsets.UTF_8))
        putBlock(out, body.toByteArray(Charsets.UTF_8))
        putBlock(out, longToBytes(ts))
        return out.toByteArray()
    }

    // True if a (signed) timestamp is inside the accepted window.
    fun timestampFresh(ts: Long): Boolean {
        val now = System.currentTimeMillis()
        return ts <= now + MAX_FUTURE_MS && ts >= now - MAX_AGE_MS
    }

    private fun signData(priv: PrivateKey, data: ByteArray): ByteArray {
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(priv)
        s.update(data)
        return s.sign()
    }

    private fun verifyData(pubDer: ByteArray, data: ByteArray, sig: ByteArray): Boolean =
        try {
            val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(pubDer))
            val v = Signature.getInstance("SHA256withECDSA")
            v.initVerify(pub)
            v.update(data)
            v.verify(sig)
        } catch (_: Exception) {
            false
        }

    fun signPub(priv: PrivateKey, name: String, ecDer: ByteArray, kemPub: ByteArray, ts: Long): ByteArray =
        signData(priv, pubSigInput(name, ecDer, kemPub, ts))

    fun verifyPub(name: String, ecDer: ByteArray, kemPub: ByteArray, ts: Long, sig: ByteArray): Boolean =
        verifyData(ecDer, pubSigInput(name, ecDer, kemPub, ts), sig)

    fun signGroup(priv: PrivateKey, senderDer: ByteArray, room: String, body: String, ts: Long): ByteArray =
        signData(priv, grpSigInput(senderDer, room, body, ts))

    fun verifyGroup(senderDer: ByteArray, room: String, body: String, ts: Long, sig: ByteArray): Boolean =
        verifyData(senderDer, grpSigInput(senderDer, room, body, ts), sig)

    // ---------- hybrid key derivation ----------

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        return m.doFinal(data)
    }

    private fun ecdhSecret(priv: PrivateKey, pubDer: ByteArray): ByteArray {
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(pubDer))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv)
        ka.doPhase(pub, true)
        return ka.generateSecret()
    }

    // HKDF-SHA256: the AES key is derived from the ECDH secret + the ML-KEM secret.
    // It stays safe as long as either one remains unbroken.
    private fun deriveHybridAes(
        ecdh: ByteArray,
        kem: ByteArray,
        ephPub: ByteArray,
        kemCt: ByteArray
    ): SecretKeySpec {
        val prk = hmac("meshchat-hybrid-v2".toByteArray(Charsets.UTF_8), ecdh + kem)
        val info = "meshchat-aes-v2".toByteArray(Charsets.UTF_8) + ephPub + kemCt + byteArrayOf(1)
        return SecretKeySpec(hmac(prk, info), "AES")
    }

    // ---------- length-prefixed block helpers (2 bytes) ----------

    private fun putBlock(out: ByteArrayOutputStream, b: ByteArray) {
        out.write((b.size shr 8) and 0xFF)
        out.write(b.size and 0xFF)
        out.write(b)
    }

    private fun readBlock(buf: ByteArray, pos: IntArray): ByteArray? {
        if (pos[0] + 2 > buf.size) return null
        val n = ((buf[pos[0]].toInt() and 0xFF) shl 8) or (buf[pos[0] + 1].toInt() and 0xFF)
        pos[0] += 2
        if (n < 0 || pos[0] + n > buf.size) return null
        val r = buf.copyOfRange(pos[0], pos[0] + n)
        pos[0] += n
        return r
    }

    private fun longToBytes(v: Long): ByteArray =
        ByteArray(8) { i -> (v shr (56 - 8 * i)).toByte() }

    private fun bytesToLong(b: ByteArray): Long {
        var v = 0L
        for (x in b) v = (v shl 8) or (x.toLong() and 0xFF)
        return v
    }

    // Signed data: bound to the packet ID, recipient, sender, message body and time.
    private fun sigInput(
        id: ByteArray,
        recipDer: ByteArray,
        senderDer: ByteArray,
        body: ByteArray,
        ts: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, MSG_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, id)
        putBlock(out, recipDer)
        putBlock(out, senderDer)
        putBlock(out, body)
        putBlock(out, ts)
        return out.toByteArray()
    }

    // Packet format: id|ttl|ephPub|kemCt|iv|ct
    fun wrap(
        text: String,
        recipDer: ByteArray,
        recipKemPub: ByteArray,
        senderPriv: PrivateKey,
        senderPubDer: ByteArray,
        ttl: Int = 6
    ): String {
        val eph = newKeys()
        val rnd = SecureRandom()
        val iv = ByteArray(12).also { rnd.nextBytes(it) }
        val id = ByteArray(PKT_ID_LEN).also { rnd.nextBytes(it) }
        val body = text.toByteArray(Charsets.UTF_8)
        val tsBytes = longToBytes(System.currentTimeMillis())

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(senderPriv)
        signer.update(sigInput(id, recipDer, senderPubDer, body, tsBytes))
        val sig = signer.sign()

        val inner = ByteArrayOutputStream()
        putBlock(inner, senderPubDer)
        putBlock(inner, sig)
        putBlock(inner, body)
        putBlock(inner, tsBytes)
        val innerBytes = inner.toByteArray()

        val padSizes = listOf(256, 512, 2048, 4096)
        val size = padSizes.firstOrNull { it >= innerBytes.size } ?: innerBytes.size
        val pad = innerBytes.copyOf(size)

        val ephPubEnc = eph.public.encoded
        val ecdh = ecdhSecret(eph.private, recipDer)
        val enc = MLKEMGenerator(rnd).generateEncapsulated(kemPubFromBytes(recipKemPub))
        val kemCt = enc.encapsulation
        val aes = deriveHybridAes(ecdh, enc.secret, ephPubEnc, kemCt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aes, GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(pad)
        return listOf(
            b64(id),
            ttl.coerceIn(1, 16).toString(),
            b64(ephPubEnc),
            b64(kemCt),
            b64(iv),
            b64(ct)
        ).joinToString("|")
    }

    fun open(
        line: String,
        priv: PrivateKey,
        kemPriv: MLKEMPrivateKeyParameters,
        myPubDer: ByteArray
    ): DirectMsg? {
        return try {
            val p = line.split("|")
            if (p.size != 6) return null
            val idBytes = ub(p[0])
            val ephPub = ub(p[2])
            val kemCt = ub(p[3])
            val iv = ub(p[4])
            val ct = ub(p[5])
            if (idBytes.size != PKT_ID_LEN || ephPub.isEmpty() || kemCt.size != KEM_CT_LEN ||
                iv.size != 12 || ct.isEmpty()
            ) return null

            val ecdh = ecdhSecret(priv, ephPub)
            val kemSecret = MLKEMExtractor(kemPriv).extractSecret(kemCt)
            val aes = deriveHybridAes(ecdh, kemSecret, ephPub, kemCt)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(128, iv))
            val pt = cipher.doFinal(ct)

            val pos = intArrayOf(0)
            val senderDer = readBlock(pt, pos) ?: return null
            val sig = readBlock(pt, pos) ?: return null
            val body = readBlock(pt, pos) ?: return null
            val tsBytes = readBlock(pt, pos) ?: return null
            if (tsBytes.size != 8) return null
            if (senderDer.isEmpty() || senderDer.size > 200) return null
            if (sig.isEmpty() || sig.size > 100) return null

            val senderPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(senderDer))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(senderPub)
            verifier.update(sigInput(idBytes, myPubDer, senderDer, body, tsBytes))
            if (!verifier.verify(sig)) return null

            // The timestamp is authenticated by the signature: reject stale or future packets.
            val ts = bytesToLong(tsBytes)
            val now = System.currentTimeMillis()
            if (ts > now + MAX_FUTURE_MS || ts < now - MAX_AGE_MS) return null

            DirectMsg(String(body, Charsets.UTF_8), senderDer, ts)
        } catch (_: Exception) {
            null
        }
    }

    // ---------- group encryption ----------

    // Manual PBKDF2-HMAC-SHA256 (one 32-byte block), safe to use on Android API 23+.
    private fun pbkdf2(pass: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(pass, "HmacSHA256"))
        mac.update(salt)
        mac.update(byteArrayOf(0, 0, 0, 1))
        var u = mac.doFinal()
        val out = u.copyOf()
        for (i in 1 until iterations) {
            u = mac.doFinal(u)
            for (j in out.indices) {
                out[j] = (out[j].toInt() xor u[j].toInt()).toByte()
            }
        }
        return out
    }

    fun deriveGroupKey(name: String, pass: String): SecretKeySpec {
        val salt = MessageDigest.getInstance("SHA-256")
            .digest("meshchat-grp-v2:$name".toByteArray(Charsets.UTF_8))
        val raw = pbkdf2(pass.toByteArray(Charsets.UTF_8), salt, GROUP_PBKDF2_ITER)
        return SecretKeySpec(raw, "AES")
    }

    fun groupSeal(key: SecretKeySpec, room: String, text: String): String {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(room.toByteArray(Charsets.UTF_8))
        val ct = cipher.doFinal(text.toByteArray(Charsets.UTF_8))
        return b64(iv + ct)
    }

    fun groupOpen(key: SecretKeySpec, room: String, blob: String): String? {
        return try {
            val raw = ub(blob)
            if (raw.size < 12 + 16 + 1) return null
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(room.toByteArray(Charsets.UTF_8))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }
}
