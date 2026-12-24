package com.example.meshchat

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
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
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// Message encryption. No Android types, so the PC version compiles this same file.

// Result of opening a direct message whose signature is valid.
class DirectMsg(val text: String, val senderDer: ByteArray)

interface CipherSuite {
    val id: String
    fun encrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray
    fun decrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray
}

object ChaCha20Poly1305Suite : CipherSuite {
    override val id: String = "chacha20-poly1305-rfc8439"

    override fun encrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray
    ): ByteArray = crypt(Cipher.ENCRYPT_MODE, key, nonce, aad, plaintext)

    override fun decrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray
    ): ByteArray = crypt(Cipher.DECRYPT_MODE, key, nonce, aad, ciphertext)

    private fun crypt(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 12)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305", BouncyCastleProvider())
        cipher.init(mode, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(input)
    }
}

object MeshCrypto {
    // OWASP's current recommendation for PBKDF2-HMAC-SHA256 is 600,000 iterations.
    // The first key derivation for a room can take a few seconds on slow phones.
    private const val GROUP_PBKDF2_ITER = 600_000
    private const val MSG_SIG_TAG = "meshchat-msg-v2"

    // Direct packet ID length (bytes) and the accepted age window for direct
    // messages. The timestamp is signed, so a recorded packet cannot be replayed
    // outside this window; inside it, the dedupe cache rejects repeats.
    const val PKT_ID_LEN = 8
    private const val MAX_AGE_MS = 12L * 60 * 60 * 1000
    const val DEFAULT_MAX_AGE_MS = MAX_AGE_MS
    private const val MAX_FUTURE_MS = 10L * 60 * 1000
    // Messages carried by hand through another app may be opened this long after sending.
    const val CARRY_MAX_AGE_MS = 40L * 60 * 60 * 1000
    private const val PUB_SIG_TAG = "meshchat-pub-v1"
    private const val GRP_SIG_TAG = "meshchat-grp-v2"

    // ML-KEM sizes (FIPS 203).
    const val KEM_PUB_LEN = 1184
    const val KEM_CT_LEN = 1088
    const val KEM_1024_PUB_LEN = 1568
    const val KEM_1024_CT_LEN = 1568

    fun newKeys(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    // ---------- ML-KEM ----------

    fun newKemKeys(): Pair<MLKEMPrivateKeyParameters, MLKEMPublicKeyParameters> {
        return newKemKeys(MLKEMParameters.ml_kem_768)
    }

    fun newKemKeys(parameters: MLKEMParameters): Pair<MLKEMPrivateKeyParameters, MLKEMPublicKeyParameters> {
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(SecureRandom(), parameters))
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

    fun kem1024PrivFromBytes(b: ByteArray): MLKEMPrivateKeyParameters =
        MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, b)

    fun kem1024PubFromBytes(b: ByteArray): MLKEMPublicKeyParameters =
        MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, b)

    // ---------- PUB and GRP frame signatures ----------

    private fun pubSigInput(name: String, ecDer: ByteArray, kemPub: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, PUB_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, name.toByteArray(Charsets.UTF_8))
        putBlock(out, ecDer)
        putBlock(out, kemPub)
        return out.toByteArray()
    }

    private fun pubV2SigInput(
        name: String,
        ecDer: ByteArray,
        kemPub: ByteArray,
        kem1024Pub: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, "meshchat-pub-v2".toByteArray(Charsets.UTF_8))
        putBlock(out, name.toByteArray(Charsets.UTF_8))
        putBlock(out, ecDer)
        putBlock(out, kemPub)
        putBlock(out, kem1024Pub)
        return out.toByteArray()
    }

    fun pubPqSigInput(name: String, ecDer: ByteArray, pqPub: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, "meshchat-pub-v3".toByteArray(Charsets.UTF_8))
        putBlock(out, name.toByteArray(Charsets.UTF_8))
        putBlock(out, ecDer)
        putBlock(out, pqPub)
        return out.toByteArray()
    }

    fun signPubPq(priv: PrivateKey, data: ByteArray): ByteArray = signData(priv, data)

    fun verifyPubPq(ecDer: ByteArray, data: ByteArray, sig: ByteArray): Boolean = verifyData(ecDer, data, sig)

    fun grpSigInput(senderDer: ByteArray, room: String, body: String, ts: Long): ByteArray {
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

    fun signPub(priv: PrivateKey, name: String, ecDer: ByteArray, kemPub: ByteArray): ByteArray =
        signData(priv, pubSigInput(name, ecDer, kemPub))

    fun verifyPub(name: String, ecDer: ByteArray, kemPub: ByteArray, sig: ByteArray): Boolean =
        verifyData(ecDer, pubSigInput(name, ecDer, kemPub), sig)

    fun signPubV2(
        priv: PrivateKey,
        name: String,
        ecDer: ByteArray,
        kemPub: ByteArray,
        kem1024Pub: ByteArray
    ): ByteArray = signData(priv, pubV2SigInput(name, ecDer, kemPub, kem1024Pub))

    fun verifyPubV2(
        name: String,
        ecDer: ByteArray,
        kemPub: ByteArray,
        kem1024Pub: ByteArray,
        sig: ByteArray
    ): Boolean = verifyData(ecDer, pubV2SigInput(name, ecDer, kemPub, kem1024Pub), sig)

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
    private fun deriveLegacyHybridAes(
        ecdh: ByteArray,
        kem: ByteArray,
        ephPub: ByteArray,
        kemCt: ByteArray
    ): ByteArray {
        val ikm = ecdh + kem
        val prk = hmac("meshchat-hybrid-v2".toByteArray(Charsets.UTF_8), ikm)
        ikm.fill(0)
        val info = "meshchat-aes-v2".toByteArray(Charsets.UTF_8) + ephPub + kemCt + byteArrayOf(1)
        val result = hmac(prk, info)
        prk.fill(0)
        return result
    }

    private fun deriveVersionedHybridKey(
        ecdh: ByteArray,
        kem: ByteArray,
        ephPub: ByteArray,
        recipPub: ByteArray,
        kemCt: ByteArray,
        kemVersion: Int,
        protocolVersion: Int,
        keyLabel: String
    ): ByteArray {
        // The hybrid IKM is always ECDH || ML-KEM; the transcript is bound below.
        val protocol = "meshchat-direct".toByteArray(Charsets.UTF_8)
        val version = byteArrayOf(protocolVersion.toByte())
        val kemId = byteArrayOf(kemVersion.toByte())
        val ikm = ecdh + kem
        val prk = hmac(
            "meshchat-direct-hkdf-salt".toByteArray(Charsets.UTF_8),
            ikm
        )
        ikm.fill(0)
        val context = ByteArrayOutputStream()
        putBlock(context, protocol)
        putBlock(context, version)
        putBlock(context, kemId)
        putBlock(context, ephPub)
        putBlock(context, recipPub)
        putBlock(context, kemCt)
        putBlock(context, keyLabel.toByteArray(Charsets.UTF_8))
        val result = hmac(prk, context.toByteArray() + byteArrayOf(1))
        prk.fill(0)
        return result
    }

    private fun deriveGroupLayerKey(master: ByteArray, salt: ByteArray, room: String, label: String): ByteArray {
        val ikm = master + salt
        val prk = hmac("meshchat-group-v3-hkdf-salt".toByteArray(Charsets.UTF_8), ikm)
        ikm.fill(0)
        val info = ByteArrayOutputStream()
        putBlock(info, "meshchat-group-v3".toByteArray(Charsets.UTF_8))
        putBlock(info, room.toByteArray(Charsets.UTF_8))
        putBlock(info, label.toByteArray(Charsets.UTF_8))
        val result = hmac(prk, info.toByteArray() + byteArrayOf(1))
        prk.fill(0)
        return result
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

    fun longToBytesPublic(v: Long): ByteArray = longToBytes(v)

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
        ts: ByteArray,
        protocolVersion: Int = 1,
        kemVersion: Int = 768
    ): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(
            out,
            (if (protocolVersion == 1) MSG_SIG_TAG else "meshchat-msg-v3").toByteArray(Charsets.UTF_8)
        )
        if (protocolVersion != 1) {
            putBlock(out, byteArrayOf(protocolVersion.toByte()))
            putBlock(out, byteArrayOf(kemVersion.toByte()))
        }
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

        val pad = Padding.pad(innerBytes)

        val ephPubEnc = eph.public.encoded
        val ecdh = ecdhSecret(eph.private, recipDer)
        val enc = MLKEMGenerator(rnd).generateEncapsulated(kemPubFromBytes(recipKemPub))
        val kemCt = enc.encapsulation
        val aesKey = deriveLegacyHybridAes(ecdh, enc.secret, ephPubEnc, kemCt)
        val aes = SecretKeySpec(aesKey, "AES")
        ecdh.fill(0)
        enc.secret.fill(0)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aes, GCMParameterSpec(128, iv))
        val ct = try {
            cipher.doFinal(pad)
        } finally {
            aesKey.fill(0)
        }
        return listOf(
            b64(id),
            ttl.coerceIn(1, 16).toString(),
            b64(ephPubEnc),
            b64(kemCt),
            b64(iv),
            b64(ct)
        ).joinToString("|")
    }

    // ---- Sealed messages -------------------------------------------------------------
    // A sealed message is sent in two steps over the normal direct-message channel:
    //  1. SEAL: the text encrypted with a random 256-bit key K (AES-256-GCM, the packet
    //     ID as associated data). The receiver can only show this random-looking code.
    //  2. OPEN: later, only if the sender chooses, K itself. It travels as an ordinary
    //     direct message, so it is protected by the hybrid ECDH + ML-KEM key exchange,
    //     signed by the sender and readable only by the recipient's device.
    // Both parts are wrapped again by wrap/wrapVersioned, so relays never see them.
    const val SEAL_PREFIX = "\u0001SEAL1:"
    const val OPEN_PREFIX = "\u0001OPEN1:"
    private const val SEAL_KEY_LEN = 32

    class Sealed(val id: ByteArray, val key: ByteArray, val blob: ByteArray) {
        // The message body that goes into the normal direct-message channel.
        val body: String get() = SEAL_PREFIX + b64(id) + ":" + b64(blob)
    }

    fun seal(plain: String): Sealed {
        val rnd = SecureRandom()
        val id = ByteArray(PKT_ID_LEN).also { rnd.nextBytes(it) }
        val key = ByteArray(SEAL_KEY_LEN).also { rnd.nextBytes(it) }
        val nonce = ByteArray(12).also { rnd.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(id)
        // Padded to at least 256 bytes, so every sealed message shows a code of the same
        // length and the code does not reveal how long the message is.
        val blob = nonce + cipher.doFinal(Padding.frameText(plain.toByteArray(Charsets.UTF_8)))
        return Sealed(id, key, blob)
    }

    fun openBody(id: ByteArray, key: ByteArray): String =
        OPEN_PREFIX + b64(id) + ":" + b64(key)

    // Returns (id, blob) or null.
    fun parseSeal(text: String): Pair<ByteArray, ByteArray>? {
        if (!text.startsWith(SEAL_PREFIX)) return null
        val parts = text.removePrefix(SEAL_PREFIX).split(":")
        if (parts.size != 2) return null
        val id = ub(parts[0])
        val blob = ub(parts[1])
        if (id.size != PKT_ID_LEN || blob.size < 12 + 16) return null
        return id to blob
    }

    // A delivery confirmation: the receiver's phone sends this back, inside a normal
    // encrypted and signed direct message, once a message arrived. It carries only the
    // wire id of the message it confirms.
    const val ACK_PREFIX = "\u0001ACK1:"

    fun parseAck(text: String): String? {
        if (!text.startsWith(ACK_PREFIX)) return null
        val id = text.removePrefix(ACK_PREFIX)
        return if (ub(id).size == PKT_ID_LEN) id else null
    }

    // Returns (id, key) or null.
    fun parseOpen(text: String): Pair<ByteArray, ByteArray>? {
        if (!text.startsWith(OPEN_PREFIX)) return null
        val parts = text.removePrefix(OPEN_PREFIX).split(":")
        if (parts.size != 2) return null
        val id = ub(parts[0])
        val key = ub(parts[1])
        if (id.size != PKT_ID_LEN || key.size != SEAL_KEY_LEN) return null
        return id to key
    }

    fun unseal(id: ByteArray, key: ByteArray, blob: ByteArray): String? = try {
        if (blob.size < 12 + 16 || key.size != SEAL_KEY_LEN) {
            null
        } else {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, blob.copyOfRange(0, 12))
            )
            cipher.updateAAD(id)
            val framed = cipher.doFinal(blob.copyOfRange(12, blob.size))
            Padding.unframeText(framed)?.let { String(it, Charsets.UTF_8) }
        }
    } catch (_: Exception) {
        null
    }

    fun wrapVersioned(
        text: String,
        recipDer: ByteArray,
        recipKemPub: ByteArray,
        senderPriv: PrivateKey,
        senderPubDer: ByteArray,
        kemVersion: Int,
        useChaCha: Boolean = false,
        ttl: Int = 6,
        pqPriv: ByteArray? = null,
        useGost: Boolean = false,
        // The EC key the secret is agreed with. Normally the recipient's identity key; for
        // forward secrecy it is the recipient's current epoch key. recipDer (the identity)
        // still goes into the signature and the key derivation either way.
        recipEcdhDer: ByteArray = recipDer
    ): String {
        require(kemVersion == 768 || kemVersion == 1024)
        val protocolVersion = if (useChaCha) 3 else 2
        val eph = newKeys()
        val rnd = SecureRandom()
        val iv = ByteArray(12).also { rnd.nextBytes(it) }
        val id = ByteArray(PKT_ID_LEN).also { rnd.nextBytes(it) }
        val body = text.toByteArray(Charsets.UTF_8)
        val tsBytes = longToBytes(System.currentTimeMillis())
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(senderPriv)
        signer.update(sigInput(id, recipDer, senderPubDer, body, tsBytes, protocolVersion, kemVersion))
        val sig = signer.sign()

        val inner = ByteArrayOutputStream()
        putBlock(inner, senderPubDer)
        putBlock(inner, sig)
        putBlock(inner, body)
        putBlock(inner, tsBytes)
        // Extra trailing block: older versions stop reading after the timestamp.
        if (pqPriv != null) {
            val signed = sigInput(id, recipDer, senderPubDer, body, tsBytes, protocolVersion, kemVersion)
            putBlock(inner, PqSign.sign(pqPriv, signed))
        }
        val innerBytes = inner.toByteArray()
        val padded = Padding.pad(innerBytes)
        val ephPub = eph.public.encoded
        val ecdh = ecdhSecret(eph.private, recipEcdhDer)
        val params = if (kemVersion == 1024) MLKEMParameters.ml_kem_1024 else MLKEMParameters.ml_kem_768
        val kemPub = MLKEMPublicKeyParameters(params, recipKemPub)
        val enc = MLKEMGenerator(rnd).generateEncapsulated(kemPub)
        val kemCt = enc.encapsulation
        val aesKey = deriveVersionedHybridKey(
            ecdh, enc.secret, ephPub, recipDer, kemCt, kemVersion, protocolVersion,
            "meshchat-aes-256-gcm"
        )
        val aes = SecretKeySpec(aesKey, "AES")
        val chachaNonce = if (useChaCha) ByteArray(12).also { rnd.nextBytes(it) } else byteArrayOf()
        val chachaKey = if (useChaCha) {
            deriveVersionedHybridKey(
                ecdh, enc.secret, ephPub, recipDer, kemCt, kemVersion, protocolVersion,
                "meshchat-chacha20-poly1305"
            )
        } else {
            null
        }
        val gostKey = if (useGost) {
            deriveVersionedHybridKey(
                ecdh, enc.secret, ephPub, recipDer, kemCt, kemVersion, protocolVersion,
                "meshchat-kuznyechik"
            )
        } else {
            null
        }
        ecdh.fill(0)
        enc.secret.fill(0)
        val layered = if (gostKey != null) {
            GostLayer.seal(gostKey, byteArrayOf(protocolVersion.toByte()), padded).also { gostKey.fill(0) }
        } else {
            padded
        }
        val aesPlaintext = if (useChaCha) {
            try {
                chachaNonce + ChaCha20Poly1305Suite.encrypt(
                    chachaKey ?: error("Missing ChaCha key"),
                    chachaNonce,
                    byteArrayOf(3),
                    layered
                )
            } finally {
                chachaKey?.fill(0)
            }
        } else {
            layered
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aes, GCMParameterSpec(128, iv))
        val ct = try {
            cipher.doFinal(aesPlaintext)
        } finally {
            aesKey.fill(0)
        }
        val fields = mutableListOf(
            "D",
            protocolVersion.toString(),
            kemVersion.toString(),
            b64(id),
            ttl.coerceIn(1, 16).toString(),
            b64(ephPub),
            b64(kemCt),
            b64(iv)
        )
        if (useChaCha) fields.add(b64(chachaNonce))
        fields.add(b64(ct))
        return fields.joinToString("|")
    }

    fun open(
        line: String,
        priv: PrivateKey,
        kemPriv: MLKEMPrivateKeyParameters,
        myPubDer: ByteArray,
        kem1024Priv: MLKEMPrivateKeyParameters? = null,
        pqKeyOf: (ByteArray) -> ByteArray? = { null },
        maxAgeMs: Long = MAX_AGE_MS
    ): DirectMsg? {
        return try {
            val p = line.split("|")
            val versioned = (p.size == 9 && p[0] == "D" && p[1] == "2") ||
                (p.size == 10 && p[0] == "D" && p[1] == "3")
            if (!versioned && p.size != 6) return null
            val protocolVersion = if (versioned) p[1].toIntOrNull() ?: return null else 1
            val useChaCha = protocolVersion == 3
            val kemVersion = if (versioned) p[2].toIntOrNull() ?: return null else 768
            if (kemVersion != 768 && kemVersion != 1024) return null
            val idBytes = ub(p[if (versioned) 3 else 0])
            val ephPub = ub(p[if (versioned) 5 else 2])
            val kemCt = ub(p[if (versioned) 6 else 3])
            val iv = ub(p[if (versioned) 7 else 4])
            val chachaNonce = if (useChaCha) ub(p[8]) else byteArrayOf()
            val ct = ub(p[if (useChaCha) 9 else if (versioned) 8 else 5])
            val expectedCtLen = if (kemVersion == 1024) KEM_1024_CT_LEN else KEM_CT_LEN
            if (idBytes.size != PKT_ID_LEN || ephPub.isEmpty() || kemCt.size != expectedCtLen ||
                iv.size != 12 || ct.isEmpty() || (useChaCha && chachaNonce.size != 12)
            ) return null

            val ecdh = ecdhSecret(priv, ephPub)
            val selectedKemPriv = if (kemVersion == 1024) {
                kem1024Priv ?: return null
            } else {
                kemPriv
            }
            val kemSecret = MLKEMExtractor(selectedKemPriv).extractSecret(kemCt)
            val aesKey = if (versioned) {
                deriveVersionedHybridKey(
                    ecdh, kemSecret, ephPub, myPubDer, kemCt, kemVersion, protocolVersion,
                    "meshchat-aes-256-gcm"
                )
            } else {
                deriveLegacyHybridAes(ecdh, kemSecret, ephPub, kemCt)
            }
            val chachaKey = if (useChaCha) {
                deriveVersionedHybridKey(
                    ecdh, kemSecret, ephPub, myPubDer, kemCt, kemVersion, protocolVersion,
                    "meshchat-chacha20-poly1305"
                )
            } else {
                null
            }
            val gostKey = if (versioned) {
                deriveVersionedHybridKey(
                    ecdh, kemSecret, ephPub, myPubDer, kemCt, kemVersion, protocolVersion,
                    "meshchat-kuznyechik"
                )
            } else {
                null
            }
            val aes = SecretKeySpec(aesKey, "AES")
            ecdh.fill(0)
            kemSecret.fill(0)

            val pt = try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(128, iv))
                val aesPt = cipher.doFinal(ct)
                val layered = if (useChaCha) {
                    if (aesPt.size < 12 + 16) return null
                    val embeddedNonce = aesPt.copyOfRange(0, 12)
                    if (!embeddedNonce.contentEquals(chachaNonce)) return null
                    ChaCha20Poly1305Suite.decrypt(
                        chachaKey ?: return null,
                        chachaNonce,
                        byteArrayOf(3),
                        aesPt.copyOfRange(12, aesPt.size)
                    )
                } else {
                    aesPt
                }
                if (gostKey != null) {
                    GostLayer.open(gostKey, byteArrayOf(protocolVersion.toByte()), layered) ?: return null
                } else {
                    layered
                }
            } finally {
                aesKey.fill(0)
                chachaKey?.fill(0)
                gostKey?.fill(0)
            }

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
            verifier.update(
                sigInput(
                    idBytes, myPubDer, senderDer, body, tsBytes,
                    protocolVersion, kemVersion
                )
            )
            if (!verifier.verify(sig)) return null
            val pqSig = readBlock(pt, pos) ?: ByteArray(0)
            val signed = sigInput(
                idBytes, myPubDer, senderDer, body, tsBytes,
                protocolVersion, kemVersion
            )
            if (!PqSign.accepts(pqKeyOf(senderDer), signed, pqSig)) return null

            // The timestamp is authenticated by the signature: reject stale or future packets.
            val ts = bytesToLong(tsBytes)
            val now = System.currentTimeMillis()
            if (ts > now + MAX_FUTURE_MS || ts < now - maxAgeMs) return null

            DirectMsg(String(body, Charsets.UTF_8), senderDer)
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
            val next = mac.doFinal(u)
            u.fill(0)
            u = next
            for (j in out.indices) {
                out[j] = (out[j].toInt() xor u[j].toInt()).toByte()
            }
        }
        u.fill(0)
        return out
    }

    private fun deriveLegacyGroupKey(name: String, passBytes: ByteArray): ByteArray {
        val salt = MessageDigest.getInstance("SHA-256")
            .digest("meshchat-grp-v2:$name".toByteArray(Charsets.UTF_8))
        return pbkdf2(passBytes, salt, GROUP_PBKDF2_ITER)
    }

    fun deriveArgon2id(passphrase: ByteArray, salt: ByteArray): ByteArray {
        require(salt.size >= 16)
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withIterations(3)
            .withMemoryAsKB(32 * 1024)
            .withParallelism(1)
            .build()
        return ByteArray(32).also { output ->
            Argon2BytesGenerator().apply { init(params) }.generateBytes(passphrase, output)
        }
    }

    fun groupSealArgon2(
        room: String, pass: String, text: String, double: Boolean, gost: Boolean = false
    ): String = b64(groupSealArgon2Raw(room, pass, text, double, gost))

    // Byte-level form (no android.util.Base64), so unit tests can run it on the JVM.
    // The plaintext is always padded; such bodies are sent as E5: / E6:.
    internal fun groupSealArgon2Raw(
        room: String, pass: String, text: String, double: Boolean, gost: Boolean = false
    ): ByteArray {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val passBytes = pass.toByteArray(Charsets.UTF_8)
        val master: ByteArray
        try {
            master = deriveArgon2id(passBytes, salt)
        } finally {
            passBytes.fill(0)
        }
        var padded = Padding.frameText(text.toByteArray(Charsets.UTF_8))
        if (gost) {
            val gostKey = deriveGroupLayerKey(master, salt, room, "meshchat-kuznyechik")
            padded = GostLayer.seal(gostKey, room.toByteArray(Charsets.UTF_8), padded)
            gostKey.fill(0)
        }
        try {
            return if (double) {
                salt + groupSealDoubleRaw(master, salt, room, padded)
            } else {
                val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(master, "AES"), GCMParameterSpec(128, iv))
                cipher.updateAAD(room.toByteArray(Charsets.UTF_8))
                salt + iv + cipher.doFinal(padded)
            }
        } finally {
            master.fill(0)
        }
    }

    fun groupOpenArgon2(
        room: String,
        pass: String,
        blob: String,
        double: Boolean,
        padded: Boolean = false
    ): String? = groupOpenArgon2Raw(room, pass, ub(blob), double, padded)

    internal fun groupOpenArgon2Raw(
        room: String,
        pass: String,
        raw: ByteArray,
        double: Boolean,
        padded: Boolean
    ): String? {
        return try {
            val minLength = if (double) 16 + 12 + 12 + 16 else 16 + 12 + 16
            if (raw.size < minLength) return null
            val salt = raw.copyOfRange(0, 16)
            val passBytes = pass.toByteArray(Charsets.UTF_8)
            val master: ByteArray
            try {
                master = deriveArgon2id(passBytes, salt)
            } finally {
                passBytes.fill(0)
            }
            try {
                val plain = if (double) {
                    groupOpenDoubleRaw(master, salt, room, raw.copyOfRange(16, raw.size))
                } else {
                    val iv = raw.copyOfRange(16, 28)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(
                        Cipher.DECRYPT_MODE,
                        SecretKeySpec(master, "AES"),
                        GCMParameterSpec(128, iv)
                    )
                    cipher.updateAAD(room.toByteArray(Charsets.UTF_8))
                    cipher.doFinal(raw.copyOfRange(28, raw.size))
                }
                val body = if (padded) {
                    val gostKey = deriveGroupLayerKey(master, salt, room, "meshchat-kuznyechik")
                    val inner = plain?.let { GostLayer.open(gostKey, room.toByteArray(Charsets.UTF_8), it) }
                    gostKey.fill(0)
                    inner?.let { Padding.unframeText(it) }
                } else {
                    plain
                }
                body?.let { String(it, Charsets.UTF_8) }
            } finally {
                master.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun groupOpenLegacy(room: String, pass: String, blob: String, double: Boolean): String? {
        return try {
            val raw = ub(blob)
            if (raw.size < (if (double) 16 + 12 + 12 + 16 else 12 + 16)) return null
            val passBytes = pass.toByteArray(Charsets.UTF_8)
            val master = try {
                deriveLegacyGroupKey(room, passBytes)
            } finally {
                passBytes.fill(0)
            }
            try {
                if (double) {
                    groupOpenDoubleRaw(master, raw.copyOfRange(0, 16), room, raw.copyOfRange(16, raw.size))
                        ?.let { String(it, Charsets.UTF_8) }
                } else {
                    val iv = raw.copyOfRange(0, 12)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(
                        Cipher.DECRYPT_MODE, SecretKeySpec(master, "AES"), GCMParameterSpec(128, iv)
                    )
                    cipher.updateAAD(room.toByteArray(Charsets.UTF_8))
                    String(cipher.doFinal(raw.copyOfRange(12, raw.size)), Charsets.UTF_8)
                }
            } finally {
                master.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun groupSealDoubleRaw(master: ByteArray, salt: ByteArray, room: String, plain: ByteArray): ByteArray {
        val rnd = SecureRandom()
        val aesNonce = ByteArray(12).also { rnd.nextBytes(it) }
        val chachaNonce = ByteArray(12).also { rnd.nextBytes(it) }
        val aesKey = deriveGroupLayerKey(master, salt, room, "meshchat-aes-256-gcm")
        val chachaKey = deriveGroupLayerKey(master, salt, room, "meshchat-chacha20-poly1305")
        val aad = room.toByteArray(Charsets.UTF_8)
        try {
            val inner = ChaCha20Poly1305Suite.encrypt(chachaKey, chachaNonce, aad, plain)
            val outer = Cipher.getInstance("AES/GCM/NoPadding")
            outer.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, aesNonce))
            outer.updateAAD(aad)
            val ciphertext = outer.doFinal(chachaNonce + inner)
            return aesNonce + chachaNonce + ciphertext
        } finally {
            aesKey.fill(0)
            chachaKey.fill(0)
        }
    }

    private fun groupOpenDoubleRaw(master: ByteArray, salt: ByteArray, room: String, raw: ByteArray): ByteArray? {
        return try {
            if (raw.size < 12 + 12 + 16) return null
            val aesNonce = raw.copyOfRange(0, 12)
            val chachaNonce = raw.copyOfRange(12, 24)
            val ciphertext = raw.copyOfRange(24, raw.size)
            val aesKey = deriveGroupLayerKey(master, salt, room, "meshchat-aes-256-gcm")
            val chachaKey = deriveGroupLayerKey(master, salt, room, "meshchat-chacha20-poly1305")
            try {
                val aad = room.toByteArray(Charsets.UTF_8)
                val outer = Cipher.getInstance("AES/GCM/NoPadding")
                outer.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, aesNonce))
                outer.updateAAD(aad)
                val inner = outer.doFinal(ciphertext)
                if (inner.size < 12 + 16 || !inner.copyOfRange(0, 12).contentEquals(chachaNonce)) {
                    return null
                }
                ChaCha20Poly1305Suite.decrypt(
                    chachaKey, chachaNonce, aad, inner.copyOfRange(12, inner.size)
                )
            } finally {
                aesKey.fill(0)
                chachaKey.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }
}
