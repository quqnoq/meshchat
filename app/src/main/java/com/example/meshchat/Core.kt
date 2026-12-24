package com.example.meshchat

import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch
import android.content.IntentFilter
import android.content.Intent
import android.content.BroadcastReceiver
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothClass
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.SharedPreferences
import android.location.LocationManager
import android.os.Build
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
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
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

data class IdentityBundle(
    val priv: PrivateKey,
    val pubDer: ByteArray,
    val bundle: ByteArray,
    val kemPriv: MLKEMPrivateKeyParameters,
    val kemPub: ByteArray,
    val kem1024Priv: MLKEMPrivateKeyParameters,
    val kem1024Pub: ByteArray,
    val pqPriv: ByteArray,
    val pqPub: ByteArray
)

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

class Core private constructor(private val appCtx: Context) {
    private val prefs: SharedPreferences = appCtx.getSharedPreferences("meshchat_prefs", Context.MODE_PRIVATE)
    private val lockObj = Any()

    @Volatile
    var ui: UiHook? = null

    @Volatile
    var uiVisible: Boolean = false

    val bt: BluetoothAdapter? by lazy {
        @Suppress("DEPRECATION")
        BluetoothAdapter.getDefaultAdapter()
    }

    val ident: IdentityBundle by lazy { loadOrCreateIdentity() }

    val items = ArrayList<ChatItem>()
    val contacts = LinkedHashMap<String, String>()

    // Each contact's ML-KEM public key (base64), guarded by the same lock as contacts.
    private val kemKeys = LinkedHashMap<String, String>()
    private val kem1024Keys = LinkedHashMap<String, String>()
    private val versionedContacts = LinkedHashSet<String>()

    // Each contact's PUB frame signature (base64), so it can be forwarded to other devices.
    private val pubSigs = LinkedHashMap<String, String>()
    private val pubV2Sigs = LinkedHashMap<String, String>()
    val verified = LinkedHashSet<String>()
    // Packets this phone passes on. Locked with synchronized(relayStore) around every call.
    // Time is measured with elapsedRealtime, which keeps counting while the phone sleeps and
    // does not change when the user sets the date.
    private val relayStore = RelayQueue(RELAY_MAX_ENTRIES, RELAY_MAX_AGE_MS) {
        android.os.SystemClock.elapsedRealtime()
    }

    // Each contact's signed PUB3 frame, which holds its ML-DSA key. The first key is kept.
    private val pqFrames = LinkedHashMap<String, String>()

    // Contacts that announced they can read the Kuznyechik layer (guarded by contacts).
    private val gostContacts = LinkedHashSet<String>()
    private val kem1024Contacts = LinkedHashSet<String>()
    // ChaCha20 is on by default; only contacts switched off by the user are stored.
    private val chachaOffContacts = LinkedHashSet<String>()

    // Limits concurrent incoming Bluetooth connections.
    private val connSlots = java.util.concurrent.Semaphore(MAX_CONNS)

    // Dedupe: store hashes of messages already processed (group and direct).
    private val seenGroup = LinkedHashSet<String>()
    private val seenDirect = LinkedHashSet<String>()

    private fun firstSeenIn(set: LinkedHashSet<String>, text: String, limit: Int = 512): Boolean {
        val id = b64(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))
        synchronized(set) {
            if (!set.add(id)) return false
            while (set.size > limit) {
                set.remove(set.first())
            }
        }
        recordSeen(id)
        return true
    }

    // The dedupe memory also survives an app restart, so a recorded packet cannot be shown
    // again just because the app was closed. Only the SHA-256 of a packet and the HOUR it
    // was seen are kept (never text, sender or exact time), and entries older than the
    // accepted message age (12 h, plus one hour of margin) are dropped.
    private val seenPersist = LinkedHashMap<String, Long>()
    private var seenDirty = false

    private fun recordSeen(id: String) {
        synchronized(seenPersist) {
            seenPersist.remove(id)
            seenPersist[id] = System.currentTimeMillis() / HOUR_MS
            while (seenPersist.size > DIRECT_SEEN_MAX) {
                seenPersist.remove(seenPersist.keys.first())
            }
            if (seenDirty) return
            seenDirty = true
        }
        // Write once, shortly after, so a burst of packets causes a single save.
        Thread {
            try {
                Thread.sleep(2000L)
            } catch (_: InterruptedException) {
            }
            val snap = synchronized(seenPersist) {
                seenDirty = false
                val nowH = System.currentTimeMillis() / HOUR_MS
                seenPersist.entries.removeAll { nowH - it.value > SEEN_KEEP_HOURS }
                seenPersist.map { "${it.key}|${it.value}" }.toSet()
            }
            prefs.edit().putStringSet("seen_ids", snap).apply()
        }.apply { isDaemon = true }.start()
    }

    private fun loadSeen() {
        val nowH = System.currentTimeMillis() / HOUR_MS
        val saved = prefs.getStringSet("seen_ids", emptySet()).orEmpty()
        val entries = saved.mapNotNull { raw ->
            val i = raw.lastIndexOf('|')
            val h = if (i > 0) raw.substring(i + 1).toLongOrNull() else null
            if (h == null || nowH - h > SEEN_KEEP_HOURS) null else raw.substring(0, i) to h
        }.sortedBy { it.second }.takeLast(DIRECT_SEEN_MAX)
        synchronized(seenPersist) { for ((id, h) in entries) seenPersist[id] = h }
        // The saved ids are hashes of either kind of line, so both memories get them. An
        // id that is in the wrong memory is never looked up and is only a few bytes.
        synchronized(seenDirect) { for ((id, _) in entries) seenDirect.add(id) }
        synchronized(seenGroup) { for ((id, _) in entries) seenGroup.add(id) }
    }

    private fun firstSeenGroup(line: String): Boolean = firstSeenIn(seenGroup, line, DIRECT_SEEN_MAX)

    private fun alreadySeenGroup(line: String): Boolean {
        val id = b64(MessageDigest.getInstance("SHA-256").digest(line.toByteArray(Charsets.UTF_8)))
        return synchronized(seenGroup) { id in seenGroup }
    }

    private val groupGate = GroupGate()

    @Volatile
    var lastMsg: String = ""

    @Volatile
    var groupMode: Boolean = false

    @Volatile
    var groupName: String = "mesh-room"

    @Volatile
    var groupPass: String = ""

    @Volatile
    var groupDoubleEncryption: Boolean = true

    @Volatile
    var shareContactDirectory: Boolean = false

    // Sound (or vibration, in vibrate mode) when a message arrives.
    @Volatile
    var soundOn: Boolean = true

    // Contacts whose app announced that it understands delivery confirmations, and my own
    // switch for sending them. Confirmations are only sent to such contacts, so older
    // versions never see them as odd text.
    private val ackContacts = LinkedHashSet<String>()

    @Volatile
    var ackOn: Boolean = true

    // Forward secrecy (on by default). When on, this phone makes a new set of epoch keys
    // every day, announces it to contacts, deletes the old private halves after
    // EpochKeys.KEEP_MS, and encrypts to a contact's epoch keys when it knows them.
    @Volatile
    var fsOn: Boolean = true

    private val epochKeys = ArrayList<EpochKeys>()

    private class EpochPub(
        val created: Long,
        val ecDer: ByteArray,
        val kem: ByteArray,
        val kem1024: ByteArray,
        val frame: String
    )

    private val contactEpoch = HashMap<String, EpochPub>()

    fun updateFs(enabled: Boolean) {
        fsOn = enabled
        prefs.edit().putBoolean("fs_on", enabled).apply()
        if (enabled) maintainEpochs()
    }

    fun updateAck(enabled: Boolean) {
        ackOn = enabled
        prefs.edit().putBoolean("ack_on", enabled).apply()
    }

    @Volatile
    var jitterLevel: Int = Jitter.DEFAULT_LEVEL

    @Volatile
    var gostLayer: Boolean = true

    // Direct messages are sent sealed: the receiver sees a random-looking code until the
    // sender sends the unlock code.
    var sealMode: Boolean = true

    @Volatile
    var themeIdx: Int = 0

    // Accent color index (ACCENTS). -1 = theme default.
    @Volatile
    var accentIdx: Int = -1

    @Volatile
    var lang: Lang = Lang.ID

    @Volatile
    var appLock: Boolean = false

    @Volatile
    private var meshRunning: Boolean = false

    @Volatile
    private var stopRequested: Boolean = false

    init {
        themeIdx = prefs.getInt("theme_idx", 0).coerceIn(0, THEMES.size - 1)
        accentIdx = prefs.getInt("accent_idx", -1)
        lang = runCatching { Lang.valueOf(prefs.getString("lang", Lang.ID.name) ?: Lang.ID.name) }
            .getOrDefault(Lang.ID)
        appLock = prefs.getBoolean("app_lock", false)
        groupMode = prefs.getBoolean("group_mode", false)
        groupName = cleanName(prefs.getString("group_name", "mesh-room") ?: "mesh-room").ifEmpty { "mesh-room" }
        groupDoubleEncryption = prefs.getBoolean("group_double_encryption", true)
        shareContactDirectory = prefs.getBoolean("share_contact_directory", false)
        soundOn = prefs.getBoolean("sound_on", true)
        ackOn = prefs.getBoolean("ack_on", true)
        fsOn = prefs.getBoolean("fs_on", true)
        synchronized(ackContacts) {
            prefs.getStringSet("ack_contacts", emptySet())?.let { ackContacts.addAll(it) }
        }
        gostLayer = prefs.getBoolean("gost_layer", true)
        sealMode = prefs.getBoolean("seal_mode", true)
        jitterLevel = prefs.getInt("jitter_level", Jitter.DEFAULT_LEVEL)
            .coerceIn(0, Jitter.LEVELS.size - 1)
        loadSeen()
        synchronized(kem1024Contacts) {
            prefs.getStringSet("kem1024_contacts", emptySet())?.let { kem1024Contacts.addAll(it) }
        }
        synchronized(chachaOffContacts) {
            prefs.getStringSet("chacha_off_contacts", emptySet())?.let { chachaOffContacts.addAll(it) }
        }
        synchronized(verified) {
            prefs.getStringSet("verified_keys", emptySet())?.let { verified.addAll(it) }
        }
        synchronized(contacts) {
            prefs.getStringSet("saved_contacts", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                if (idx > 0) {
                    val k = entry.substring(0, idx)
                    val v = entry.substring(idx + 2)
                    if (k.isNotEmpty() && v.isNotEmpty()) contacts[k] = v
                }
            }
            prefs.getStringSet("saved_kem", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                if (idx > 0) {
                    val k = entry.substring(0, idx)
                    val v = entry.substring(idx + 2)
                    if (k.isNotEmpty() && v.isNotEmpty()) kemKeys[k] = v
                }
            }
            prefs.getStringSet("saved_sig", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                if (idx > 0) {
                    val k = entry.substring(0, idx)
                    val v = entry.substring(idx + 2)
                    if (k.isNotEmpty() && v.isNotEmpty()) pubSigs[k] = v
                }
            }
            prefs.getStringSet("saved_kem1024", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                if (idx > 0) {
                    val k = entry.substring(0, idx)
                    val v = entry.substring(idx + 2)
                    if (k.isNotEmpty() && v.isNotEmpty()) kem1024Keys[k] = v
                }
            }
            prefs.getStringSet("saved_sig_v2", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                if (idx > 0) {
                    val k = entry.substring(0, idx)
                    val v = entry.substring(idx + 2)
                    if (k.isNotEmpty() && v.isNotEmpty()) pubV2Sigs[k] = v
                }
            }
            versionedContacts.addAll(kem1024Keys.keys)
            prefs.getStringSet("gost_contacts", emptySet())?.let { gostContacts.addAll(it) }
            prefs.getStringSet("saved_pq", emptySet())?.forEach { frame ->
                val p = frame.split("|")
                if (p.size == 6) pqFrames[p[2]] = frame
            }
        }
        loadEpochState()
    }

    // ---------- Forward secrecy: epoch keys ----------

    private fun loadEpochState() {
        val now = System.currentTimeMillis()
        // My own epoch keys (private halves are wrapped with the Keystore key).
        prefs.getStringSet("epoch_keys", emptySet())?.forEach { raw ->
            try {
                val f = raw.split("|")
                if (f.size != 7) return@forEach
                val created = f[0].toLong()
                if (EpochKeys.expired(created, now)) return@forEach
                val ec = unsealPrivKey(f[4]) ?: return@forEach
                val kem = unsealPrivKey(f[5]) ?: return@forEach
                val kem1024 = unsealPrivKey(f[6]) ?: return@forEach
                val k = EpochKeys.restore(created, ec, ub(f[1]), kem, ub(f[2]), kem1024, ub(f[3]))
                synchronized(epochKeys) { epochKeys.add(k) }
            } catch (_: Exception) {
            }
        }
        synchronized(epochKeys) { epochKeys.sortBy { it.createdMs } }
        // Epoch keys my contacts announced; they are checked again like new ones.
        prefs.getStringSet("epoch_frames", emptySet())?.forEach { frame ->
            val p = frame.split("|")
            if (p.size == 8 && p[0] == "EPOCH") learnEpoch(frame, p, persist = false)
        }
    }

    private fun saveEpochsLocked() {
        val set = epochKeys.map { k ->
            listOf(
                k.createdMs.toString(), b64(k.ecPubDer), b64(k.kemPub), b64(k.kem1024Pub),
                sealPrivKey(k.rawEc()), sealPrivKey(k.rawKem()), sealPrivKey(k.rawKem1024())
            ).joinToString("|")
        }.toSet()
        prefs.edit().putStringSet("epoch_keys", set).apply()
    }

    // Deletes expired private halves, and makes a new key set when the newest is a day old.
    private fun maintainEpochs() {
        val now = System.currentTimeMillis()
        synchronized(epochKeys) {
            var changed = epochKeys.removeAll { EpochKeys.expired(it.createdMs, now) }
            val newest = epochKeys.maxOfOrNull { it.createdMs }
            if (fsOn && (newest == null || now - newest >= EpochKeys.DAY_MS)) {
                epochKeys.add(EpochKeys.create(now))
                changed = true
            }
            if (changed) saveEpochsLocked()
        }
    }

    // EPOCH|ecKey|created|ecEpoch|kemEpoch768|kemEpoch1024|ecdsaSignature|mlDsaSignature
    // Both signatures are required, so breaking ECDSA alone cannot swap in someone's keys.
    private fun learnEpoch(line: String, p: List<String>, persist: Boolean = true) {
        try {
            val key = p[1]
            val created = p[2].toLongOrNull() ?: return
            if (!EpochKeys.usable(created, System.currentTimeMillis())) return
            if (synchronized(contacts) { key !in contacts }) return
            val old = synchronized(contactEpoch) { contactEpoch[key] }
            if (old != null && old.created >= created) return
            val idDer = ub(key)
            val ecDer = ub(p[3])
            val kem = ub(p[4])
            val kem1024 = ub(p[5])
            if (idDer.isEmpty() || idDer.size > 200 || ecDer.isEmpty() || ecDer.size > 200) return
            if (kem.size != MeshCrypto.KEM_PUB_LEN || kem1024.size != MeshCrypto.KEM_1024_PUB_LEN) return
            val input = EpochKeys.announceInput(idDer, created, ecDer, kem, kem1024)
            if (!MeshCrypto.verifyPubPq(idDer, input, ub(p[6]))) return
            val pq = pqKeyOf(key) ?: return
            if (!PqSign.verify(pq, input, ub(p[7]))) return
            synchronized(contactEpoch) { contactEpoch[key] = EpochPub(created, ecDer, kem, kem1024, line) }
            if (persist) {
                val frames = synchronized(contactEpoch) { contactEpoch.values.map { it.frame }.toSet() }
                prefs.edit().putStringSet("epoch_frames", frames).apply()
            }
        } catch (_: Exception) {
        }
    }

    // A packet is opened with the long-term keys first, then with each epoch key set.
    // A packet is not tagged with the key it was made for, so nothing about the
    // recipient is visible on the air.
    private fun openAny(line: String, maxAgeMs: Long? = null): DirectMsg? {
        val age = maxAgeMs ?: MeshCrypto.DEFAULT_MAX_AGE_MS
        MeshCrypto.open(
            line, ident.priv, ident.kemPriv, ident.pubDer, ident.kem1024Priv,
            pqKeyOf = { pqKeyOf(b64(it)) },
            maxAgeMs = age
        )?.let { return it }
        val keys = synchronized(epochKeys) { epochKeys.toList() }
        for (k in keys.asReversed()) {
            MeshCrypto.open(
                line, k.ecPriv, k.kemPriv, ident.pubDer, k.kem1024Priv,
                pqKeyOf = { pqKeyOf(b64(it)) },
                maxAgeMs = age
            )?.let { return it }
        }
        return null
    }

    private fun getOrCreateWrapperKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "meshchat_id_wrap_v2"
        val existing = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
            try {
                kg.init(builder.build())
                return kg.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                // StrongBox is optional on Android 9+; retain Keystore protection.
                // The flag must be cleared, or the fallback asks for StrongBox again.
                builder.setIsStrongBoxBacked(false)
            }
        }
        kg.init(builder.build())
        return kg.generateKey()
    }

    private fun legacyWrapperKey(): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return (ks.getEntry("meshchat_id_wrap_v1", null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun sealPrivKey(rawPriv: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateWrapperKey())
        val ct = cipher.doFinal(rawPriv)
        return "${b64(cipher.iv)}:${b64(ct)}"
    }

    private fun unsealPrivKey(sealed: String): ByteArray? {
        return try {
            val parts = sealed.split(":")
            if (parts.size != 2) return null
            val iv = ub(parts[0])
            val ct = ub(parts[1])
            if (iv.size != 12 || ct.isEmpty()) return null
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, getOrCreateWrapperKey(), GCMParameterSpec(128, iv))
                cipher.doFinal(ct)
            } catch (_: Exception) {
                val oldKey = legacyWrapperKey() ?: return null
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, oldKey, GCMParameterSpec(128, iv))
                cipher.doFinal(ct)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun loadOrCreateIdentity(): IdentityBundle {
        val legacyWrapperPresent = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .containsAlias("meshchat_id_wrap_v1")
        // ----- EC key (identity + signatures) -----
        val sealedPriv = prefs.getString("sealed_priv", null)
        val pubStr = prefs.getString("pub_der", null)
        var privBytes: ByteArray? = null
        var pubBytes: ByteArray? = null

        if (!sealedPriv.isNullOrEmpty() && !pubStr.isNullOrEmpty()) {
            privBytes = unsealPrivKey(sealedPriv)
            pubBytes = ub(pubStr)
        }

        val finalPriv: ByteArray
        val finalPub: ByteArray
        if (privBytes == null || pubBytes == null || pubBytes.isEmpty()) {
            val kp = MeshCrypto.newKeys()
            finalPriv = kp.private.encoded ?: error("Failed to encode EC private key")
            finalPub = kp.public.encoded ?: error("Failed to encode EC public key")
            prefs.edit()
                .putString("sealed_priv", sealPrivKey(finalPriv))
                .putString("pub_der", b64(finalPub))
                .apply()
        } else {
            finalPriv = privBytes
            finalPub = pubBytes
        }

        // ----- ML-KEM-768 key (post-quantum key exchange) -----
        val sealedKem = prefs.getString("sealed_kem_priv", null)
        val kemPubStr = prefs.getString("kem_pub", null)
        var kemPrivBytes: ByteArray? = null
        var kemPubBytes: ByteArray? = null

        if (!sealedKem.isNullOrEmpty() && !kemPubStr.isNullOrEmpty()) {
            kemPrivBytes = unsealPrivKey(sealedKem)
            kemPubBytes = ub(kemPubStr)
        }

        val kemPriv: MLKEMPrivateKeyParameters
        val kemPub: ByteArray
        if (kemPrivBytes == null || kemPubBytes == null || kemPubBytes.size != MeshCrypto.KEM_PUB_LEN) {
            val (kPriv, kPub) = MeshCrypto.newKemKeys()
            kemPriv = kPriv
            kemPub = kPub.encoded
            val rawPrivate = kPriv.encoded
            prefs.edit()
                .putString("sealed_kem_priv", sealPrivKey(rawPrivate))
                .putString("kem_pub", b64(kemPub))
                .apply()
            rawPrivate.fill(0)
        } else {
            kemPriv = MeshCrypto.kemPrivFromBytes(kemPrivBytes)
            kemPub = kemPubBytes
        }

        val sealedKem1024 = prefs.getString("sealed_kem1024_priv", null)
        val kem1024PubStr = prefs.getString("kem1024_pub", null)
        var kem1024PrivBytes: ByteArray? = null
        var kem1024PubBytes: ByteArray? = null
        if (!sealedKem1024.isNullOrEmpty() && !kem1024PubStr.isNullOrEmpty()) {
            kem1024PrivBytes = unsealPrivKey(sealedKem1024)
            kem1024PubBytes = ub(kem1024PubStr)
        }
        val kem1024Priv: MLKEMPrivateKeyParameters
        val kem1024Pub: ByteArray
        if (kem1024PrivBytes == null || kem1024PubBytes == null ||
            kem1024PubBytes.size != MeshCrypto.KEM_1024_PUB_LEN
        ) {
            val (kPriv, kPub) = MeshCrypto.newKemKeys(MLKEMParameters.ml_kem_1024)
            kem1024Priv = kPriv
            kem1024Pub = kPub.encoded
            val rawPrivate = kPriv.encoded
            prefs.edit()
                .putString("sealed_kem1024_priv", sealPrivKey(rawPrivate))
                .putString("kem1024_pub", b64(kem1024Pub))
                .apply()
            rawPrivate.fill(0)
        } else {
            kem1024Priv = MeshCrypto.kem1024PrivFromBytes(kem1024PrivBytes)
            kem1024Pub = kem1024PubBytes
            kem1024PrivBytes.fill(0)
        }

        // ----- ML-DSA-65 key (post-quantum signatures) -----
        val sealedPq = prefs.getString("sealed_pq_priv", null)
        var pqPrivBytes: ByteArray? = if (sealedPq.isNullOrEmpty()) null else unsealPrivKey(sealedPq)
        var pqPubBytes: ByteArray = ub(prefs.getString("pq_pub", null).orEmpty())
        if (pqPrivBytes == null || pqPubBytes.size != PqSign.PUB_LEN) {
            val (newPriv, newPub) = PqSign.newKeys()
            pqPrivBytes = newPriv
            pqPubBytes = newPub
            prefs.edit()
                .putString("sealed_pq_priv", sealPrivKey(newPriv))
                .putString("pq_pub", b64(newPub))
                .apply()
        }

        val privKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(finalPriv))
        val kem768Raw = kemPriv.encoded
        val kem1024Raw = kem1024Priv.encoded
        if (legacyWrapperPresent) {
            val saved = prefs.edit()
                .putString("sealed_priv", sealPrivKey(finalPriv))
                .putString("sealed_kem_priv", sealPrivKey(kem768Raw))
                .putString("sealed_kem1024_priv", sealPrivKey(kem1024Raw))
                .putString("sealed_pq_priv", sealPrivKey(pqPrivBytes))
                .commit()
            check(saved) { "Could not persist encrypted identity keys" }
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            keyStore.deleteEntry("meshchat_id_wrap_v1")
        }
        privBytes?.fill(0)
        kemPrivBytes?.fill(0)
        kem1024PrivBytes?.fill(0)
        kem768Raw.fill(0)
        kem1024Raw.fill(0)
        finalPriv.fill(0)
        val digest = MessageDigest.getInstance("SHA-256").digest(finalPub)
        return IdentityBundle(
            priv = privKey,
            pubDer = finalPub,
            bundle = digest,
            kemPriv = kemPriv,
            kemPub = kemPub,
            kem1024Priv = kem1024Priv,
            kem1024Pub = kem1024Pub,
            pqPriv = pqPrivBytes,
            pqPub = pqPubBytes
        )
    }

    fun say(text: String, tag: Int = GREEN) {
        val item = ChatItem(kind = 0, who = "", text = text, tag = tag)
        pushItem(item)
    }

    fun pushItem(item: ChatItem) {
        synchronized(items) {
            items.add(item)
            while (items.size > 400) {
                items.removeAt(0)
            }
        }
        if (item.kind == 1) playIncomingSound()
        ui?.onItem(item)
    }

    fun updateSound(enabled: Boolean) {
        soundOn = enabled
        prefs.edit().putBoolean("sound_on", enabled).apply()
    }

    private var lastSoundAt = 0L
    private var ringtone: Ringtone? = null

    // Plays the default notification sound for a received message. It follows the
    // phone's ringer mode: silent stays silent, vibrate mode vibrates once. Messages
    // that arrive within 1.5 seconds of each other share one sound.
    private fun playIncomingSound() {
        if (!soundOn) return
        val now = System.currentTimeMillis()
        synchronized(this) {
            if (now - lastSoundAt < 1500L) return
            lastSoundAt = now
        }
        try {
            val am = appCtx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
            when (am.ringerMode) {
                AudioManager.RINGER_MODE_NORMAL -> {
                    val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                    val r = RingtoneManager.getRingtone(appCtx, uri) ?: return
                    if (Build.VERSION.SDK_INT >= 28) {
                        r.audioAttributes = AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build()
                    } else {
                        @Suppress("DEPRECATION")
                        r.streamType = AudioManager.STREAM_NOTIFICATION
                    }
                    ringtone?.stop()
                    ringtone = r
                    r.play()
                }
                AudioManager.RINGER_MODE_VIBRATE -> {
                    @Suppress("DEPRECATION")
                    val v = appCtx.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                    if (v != null && v.hasVibrator()) {
                        if (Build.VERSION.SDK_INT >= 26) {
                            v.vibrate(VibrationEffect.createOneShot(250L, VibrationEffect.DEFAULT_AMPLITUDE))
                        } else {
                            @Suppress("DEPRECATION")
                            v.vibrate(250L)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    fun clearUnread() {
    }

    fun cleanName(raw: String): String =
        raw.replace("|", " ")
            .replace("\n", " ")
            .replace("\r", " ")
            .trim()
            .take(32)

    // Names are self-asserted by the sender, so unverified contacts also show their
    // key fingerprint. Only a verified contact (✓) can be trusted by name.
    fun label(key: String): String {
        val name = synchronized(contacts) { contacts[key] }
        val ok = synchronized(verified) { key in verified }
        return when {
            ok -> "${name ?: fpShort(key)} ✓"
            name == null -> fpShort(key)
            else -> "$name [${fpShort(key)}]"
        }
    }

    // Name shown in my header and sent in my signed announcements.
    val username: String
        get() = prefs.getString("username", null) ?: "MeshChat"

    fun updateUsername(raw: String) {
        // No ✓ (it marks verified contacts) and no ':' (used when contacts are saved).
        val name = cleanName(raw.replace("✓", "").replace(":", "")).trim()
        prefs.edit().putString("username", name.ifEmpty { null }).apply()
    }

    fun updateGroupMode(enabled: Boolean) {
        groupMode = enabled
        prefs.edit().putBoolean("group_mode", enabled).apply()
    }

    fun setGroup(name: String, pass: String): Boolean {
        val clean = cleanName(name).ifEmpty { "mesh-room" }
        if (pass.isNotEmpty() && pass.length < MIN_GROUP_PASS) {
            say("[!] Passphrase must be at least $MIN_GROUP_PASS characters", YEL)
            return false
        }
        groupName = clean
        groupPass = pass
        prefs.edit().putString("group_name", clean).apply()
        say("[ok] Group: $clean", GREEN)
        if (pass.isEmpty()) {
            say(NO_PASS_MSG, YEL)
        }
        return true
    }

    fun setTheme(idx: Int) {
        val safe = idx.coerceIn(0, THEMES.size - 1)
        themeIdx = safe
        prefs.edit().putInt("theme_idx", safe).apply()
    }

    fun setAccent(idx: Int) {
        accentIdx = idx
        prefs.edit().putInt("accent_idx", idx).apply()
    }

    fun updateLang(newLang: Lang) {
        lang = newLang
        prefs.edit().putString("lang", newLang.name).apply()
    }

    fun updateAppLock(enabled: Boolean) {
        appLock = enabled
        prefs.edit().putBoolean("app_lock", enabled).apply()
    }

    fun setVerified(key: String, isVerified: Boolean) {
        synchronized(verified) {
            if (isVerified) verified.add(key) else verified.remove(key)
            prefs.edit().putStringSet("verified_keys", HashSet(verified)).apply()
        }
        ui?.onContacts()
    }

    // A contact is accepted only if its PUB frame is signed by the owner's EC key.
    fun learnContact(key: String, rawName: String, kemKey: String, sigB64: String) {
        val cleanKey = key.trim()
        if (cleanKey.isEmpty() || cleanKey == b64(ident.pubDer)) return

        // The name must already be clean, exactly as the sender signed it.
        if (rawName.isEmpty() || rawName != cleanName(rawName)) return

        val kemBytes = ub(kemKey)
        if (kemBytes.size != MeshCrypto.KEM_PUB_LEN) return
        val ecDer = ub(cleanKey)
        val sig = ub(sigB64)
        if (ecDer.isEmpty() || ecDer.size > 200) return
        if (sig.isEmpty() || sig.size > 100) return
        if (!MeshCrypto.verifyPub(rawName, ecDer, kemBytes, sig)) return

        val name = rawName
        val changed = synchronized(contacts) {
            // Bounded contact list: when full, evict the oldest unverified contact.
            // Verified contacts are never evicted; if none can be evicted, drop the new one.
            if (!contacts.containsKey(cleanKey) && contacts.size >= MAX_CONTACTS) {
                val victim = contacts.keys.firstOrNull { k -> synchronized(verified) { k !in verified } }
                    ?: return@synchronized false
                contacts.remove(victim)
                kemKeys.remove(victim)
                kem1024Keys.remove(victim)
                pubSigs.remove(victim)
                pubV2Sigs.remove(victim)
                pqFrames.remove(victim)
                gostContacts.remove(victim)
                ackContacts.remove(victim)
                versionedContacts.remove(victim)
            }
            val prevName = contacts[cleanKey]
            val prevKem = kemKeys[cleanKey]
            val prevSig = pubSigs[cleanKey]
            contacts[cleanKey] = name
            kemKeys[cleanKey] = kemKey
            pubSigs[cleanKey] = sigB64
            if (prevName != name || prevKem != kemKey || prevSig == null) {
                prefs.edit()
                    .putStringSet("saved_contacts", contacts.map { "${it.key}::${it.value}" }.toSet())
                    .putStringSet("saved_kem", kemKeys.map { "${it.key}::${it.value}" }.toSet())
                    .putStringSet("saved_sig", pubSigs.map { "${it.key}::${it.value}" }.toSet())
                    .apply()
                true
            } else {
                false
            }
        }
        if (changed) {
            ui?.onContacts()
            say("[+] Contact: $name", GREEN)
        }
    }

    fun learnContactV2(
        key: String,
        rawName: String,
        kemKey: String,
        kem1024Key: String,
        sigB64: String
    ) {
        val cleanKey = key.trim()
        if (cleanKey.isEmpty() || cleanKey == b64(ident.pubDer)) return
        if (rawName.isEmpty() || rawName != cleanName(rawName)) return
        val ecDer = ub(cleanKey)
        val kem768Bytes = ub(kemKey)
        val kem1024Bytes = ub(kem1024Key)
        val sig = ub(sigB64)
        if (ecDer.isEmpty() || ecDer.size > 200 ||
            kem768Bytes.size != MeshCrypto.KEM_PUB_LEN ||
            kem1024Bytes.size != MeshCrypto.KEM_1024_PUB_LEN ||
            sig.isEmpty() || sig.size > 100
        ) return
        if (!MeshCrypto.verifyPubV2(rawName, ecDer, kem768Bytes, kem1024Bytes, sig)) return

        val changed = synchronized(contacts) {
            if (!contacts.containsKey(cleanKey) && contacts.size >= MAX_CONTACTS) return@synchronized false
            val changed = kem1024Keys[cleanKey] != kem1024Key ||
                pubV2Sigs[cleanKey] != sigB64 || contacts[cleanKey] != rawName
            contacts[cleanKey] = rawName
            kemKeys[cleanKey] = kemKey
            kem1024Keys[cleanKey] = kem1024Key
            pubV2Sigs[cleanKey] = sigB64
            versionedContacts.add(cleanKey)
            if (changed) {
                prefs.edit()
                    .putStringSet("saved_contacts", contacts.map { "${it.key}::${it.value}" }.toSet())
                    .putStringSet("saved_kem", kemKeys.map { "${it.key}::${it.value}" }.toSet())
                    .putStringSet("saved_kem1024", kem1024Keys.map { "${it.key}::${it.value}" }.toSet())
                    .putStringSet("saved_sig_v2", pubV2Sigs.map { "${it.key}::${it.value}" }.toSet())
                    .apply()
            }
            changed
        }
        if (changed) {
            ui?.onContacts()
            say("[+] Contact supports protocol v2: $rawName", GREEN)
        }
    }

    // PUB3|name|ecKey|mlDsaKey|ecdsaSignature|mlDsaSignature
    private fun learnPqKey(line: String, p: List<String>) {
        val name = p[1]
        val key = p[2]
        if (name.isEmpty() || name != cleanName(name)) return
        if (synchronized(contacts) { key !in contacts || key in pqFrames }) return
        val ecDer = ub(key)
        val pqPub = ub(p[3])
        if (ecDer.isEmpty() || ecDer.size > 200 || pqPub.size != PqSign.PUB_LEN) return
        val data = MeshCrypto.pubPqSigInput(name, ecDer, pqPub)
        if (!MeshCrypto.verifyPubPq(ecDer, data, ub(p[4]))) return
        if (!PqSign.verify(pqPub, data, ub(p[5]))) return
        synchronized(contacts) {
            if (key !in contacts || key in pqFrames) return
            pqFrames[key] = line
            prefs.edit().putStringSet("saved_pq", HashSet(pqFrames.values)).apply()
        }
        say("[+] Post-quantum signatures: $name", GREEN)
    }

    private fun pqKeyOf(key: String): ByteArray? =
        synchronized(contacts) { pqFrames[key] }?.let { ub(it.split("|")[3]) }

    // The contact's ML-DSA key (null until its signed announcement has been received), so the
    // verify dialog can show it next to the EC key.
    fun contactPqKey(key: String): ByteArray? = pqKeyOf(key)

    fun setKem1024ForContact(key: String, enabled: Boolean): Boolean {
        synchronized(contacts) {
            if (enabled && (key !in versionedContacts || kem1024Keys[key].isNullOrEmpty())) {
                return false
            }
        }
        synchronized(kem1024Contacts) {
            if (enabled) kem1024Contacts.add(key) else kem1024Contacts.remove(key)
            prefs.edit().putStringSet("kem1024_contacts", HashSet(kem1024Contacts)).apply()
        }
        return true
    }

    fun usesKem1024(key: String): Boolean = synchronized(kem1024Contacts) { key in kem1024Contacts }

    fun setChaChaForContact(key: String, enabled: Boolean): Boolean {
        synchronized(contacts) {
            if (enabled && key !in versionedContacts) return false
        }
        synchronized(chachaOffContacts) {
            if (enabled) chachaOffContacts.remove(key) else chachaOffContacts.add(key)
            prefs.edit().putStringSet("chacha_off_contacts", HashSet(chachaOffContacts)).apply()
        }
        return true
    }

    fun usesChaChaForContact(key: String): Boolean {
        val supported = synchronized(contacts) { key in versionedContacts }
        return supported && synchronized(chachaOffContacts) { key !in chachaOffContacts }
    }

    fun updateGroupDoubleEncryption(enabled: Boolean) {
        groupDoubleEncryption = enabled
        prefs.edit().putBoolean("group_double_encryption", enabled).apply()
    }

    fun updateContactSharing(enabled: Boolean) {
        shareContactDirectory = enabled
        prefs.edit().putBoolean("share_contact_directory", enabled).apply()
    }

    fun updateSealMode(enabled: Boolean) {
        sealMode = enabled
        prefs.edit().putBoolean("seal_mode", enabled).apply()
    }

    fun updateGostLayer(enabled: Boolean) {
        gostLayer = enabled
        prefs.edit().putBoolean("gost_layer", enabled).apply()
    }

    // CAP|ecKey|gost|ecdsaSignature
    private fun gostCapInput(ecDer: ByteArray): ByteArray =
        "meshchat-cap-gost-v1".toByteArray(Charsets.UTF_8) + ecDer

    // CAP|ecKey|ack|ecdsaSignature
    private fun ackCapInput(ecDer: ByteArray): ByteArray =
        "meshchat-cap-ack-v1".toByteArray(Charsets.UTF_8) + ecDer

    private fun learnCapability(p: List<String>) {
        val key = p[1]
        val isAck = p[2] == "ack"
        if (p[2] != "gost" && !isAck) return
        val set = if (isAck) ackContacts else gostContacts
        if (synchronized(contacts) { key !in contacts || key in set }) return
        val ecDer = ub(key)
        if (ecDer.isEmpty() || ecDer.size > 200) return
        val input = if (isAck) ackCapInput(ecDer) else gostCapInput(ecDer)
        if (!MeshCrypto.verifyPubPq(ecDer, input, ub(p[3]))) return
        synchronized(contacts) {
            set.add(key)
            prefs.edit().putStringSet(
                if (isAck) "ack_contacts" else "gost_contacts", HashSet(set)
            ).apply()
        }
    }

    fun updateJitterLevel(level: Int) {
        val safe = level.coerceIn(0, Jitter.LEVELS.size - 1)
        jitterLevel = safe
        prefs.edit().putInt("jitter_level", safe).apply()
    }

    // Pasted messages are valid longer than radio packets, so they need a longer memory.
    private fun firstCarried(id: String): Boolean = synchronized(seenPersist) {
        val seen = CarriedSeen(prefs.getStringSet("carried_ids", emptySet()).orEmpty())
        val fresh = seen.add(id, System.currentTimeMillis() / HOUR_MS)
        if (fresh) prefs.edit().putStringSet("carried_ids", seen.save()).apply()
        fresh
    }

    // ---------- copy and paste through another app (WhatsApp and the like) ----------
    // For a contact who is out of Bluetooth range. The text is the same signed and
    // encrypted packet as on the radio, so only the recipient's phone can open it.

    // My public keys and name. The other phone pastes this to add me as a contact.
    fun exportKeyCard(): String {
        val frames = announceFrames().lines().filter {
            it.startsWith("PUB|") || it.startsWith("PUB2|") || it.startsWith("PUB3|") ||
                (it.startsWith("CAP|") && it.contains("|gost|"))
        }
        return KEY_CARD_PREFIX + b64(frames.joinToString("\n").toByteArray(Charsets.UTF_8))
    }

    // Returns the text to copy, or null (after telling the user why).
    fun exportMessage(text: String, recip: String): String? {
        if (text.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
            say("[!] Pesan terlalu panjang (maksimum $MAX_BYTES byte)", YEL)
            return null
        }
        val wrapped = wrapDirect(recip, text, carried = true) ?: return null
        pushItem(ChatItem(kind = 2, who = "${label(recip)} (WA)", text = text, tag = GREEN))
        return TEXT_MSG_PREFIX + wrapped
    }

    fun importText(clip: String) {
        try {
            when {
                clip.contains(KEY_CARD_PREFIX) -> {
                    val data = clip.substringAfter(KEY_CARD_PREFIX).filterNot { it.isWhitespace() }
                    val lines = String(ub(data), Charsets.UTF_8).lines()
                        .filter { it.startsWith("PUB") || it.startsWith("CAP|") }
                    val key = lines.firstOrNull { it.startsWith("PUB|") }?.split("|")?.getOrNull(2)
                    lines.forEach { onWireLine(it) }
                    if (key != null && synchronized(contacts) { key in contacts }) {
                        say("[ok] Kontak: ${label(key)}. PIN: ${pinOf(ub(key))}. Lalu buka verifikasi kontak dan cocokkan kedua sidik jari", GREEN)
                    } else {
                        say("[!] Kunci tidak bisa dibaca. Salin seluruh teksnya", YEL)
                    }
                }
                clip.contains(TEXT_MSG_PREFIX) -> {
                    val line = clip.substringAfter(TEXT_MSG_PREFIX).filterNot { it.isWhitespace() }
                    val opened = if (line.length <= MAX_LINE_CHARS) {
                        openAny(line, MeshCrypto.CARRY_MAX_AGE_MS)
                    } else {
                        null
                    }
                    val rk = relayKey(line)
                    if (opened == null || rk == null) {
                        say("[!] Tidak bisa dibuka: bukan untuk HP ini, sudah lewat 40 jam, atau teksnya terpotong", YEL)
                        return
                    }
                    if (!firstCarried(rk) || !firstSeenIn(seenDirect, rk, DIRECT_SEEN_MAX)) {
                        say("[!] Pesan ini sudah pernah dibuka", YEL)
                        return
                    }
                    val senderKey = b64(opened.senderDer)
                    lastMsg = opened.text
                    val isVer = synchronized(verified) { senderKey in verified }
                    pushItem(
                        ChatItem(
                            kind = 1, who = "${label(senderKey)} (WA)", text = opened.text,
                            tag = if (isVer) GREEN else YEL
                        )
                    )
                }
                else -> say("[!] Salin dulu teks MeshChat dari WA", YEL)
            }
        } catch (_: Exception) {
            say("[!] Teks tidak bisa dibaca", YEL)
        }
    }

    // ---------- PIN ----------

    // Chat commands "/pin" and "/add XXXX-XXXX-XXXX". True = do not send the text.
    private fun handlePinCommand(text: String): Boolean {
        val parts = text.trim().split(Regex("\\s+"), limit = 2)
        when (parts[0].lowercase()) {
            "/pin" -> say("[ok] PIN saya: ${pinOf(ident.pubDer)}", GREEN)
            "/add" -> {
                val want = cleanPin(parts.getOrElse(1) { "" })
                if (want.length != 12) {
                    say("[!] Format: /add XXXX-XXXX-XXXX", YEL)
                    return true
                }
                val keys = synchronized(contacts) { contacts.keys.toList() }
                val key = keys.firstOrNull { cleanPin(pinOf(ub(it))) == want }
                if (key == null) {
                    Thread { connectByPin(want) }.start()
                } else {
                    sayFound(key)
                }
            }
            else -> return false
        }
        return true
    }

    // A matching PIN only finds the contact. It is short and does not cover the ML-DSA key,
    // so the ✓ is given only in the verify dialog, after both fingerprints were compared.
    private fun sayFound(key: String) {
        say("[ok] Kontak: ${label(key)}. Buka verifikasi kontak dan cocokkan kedua sidik jari", GREEN)
    }

    // ---------- PIN connect ----------

    @Volatile
    private var pinSearching = false

    // Addresses added by PIN. The mesh loop connects to them like paired devices.
    private fun pinPeers(): Set<String> =
        prefs.getStringSet("pin_peers", emptySet())?.toSet().orEmpty()

    private fun rememberPinPeer(address: String) {
        prefs.edit().putStringSet("pin_peers", HashSet(pinPeers() + address)).apply()
    }

    // connect() has no timeout of its own and can hang about 10 seconds on a phone that
    // does not run MeshChat. A watchdog closes the socket after timeoutMs.
    @SuppressLint("MissingPermission")
    private fun connectTimed(dev: BluetoothDevice, timeoutMs: Long): BluetoothSocket {
        val sock = dev.createInsecureRfcommSocketToServiceRecord(APP_UUID)
        val connected = java.util.concurrent.atomic.AtomicBoolean(false)
        val watchdog = Thread {
            try {
                Thread.sleep(timeoutMs)
                if (!connected.get()) {
                    try { sock.close() } catch (_: Exception) {}
                }
            } catch (_: InterruptedException) {
            }
        }
        watchdog.isDaemon = true
        watchdog.start()
        try {
            sock.connect()
            connected.set(true)
        } catch (e: Exception) {
            try { sock.close() } catch (_: Exception) {}
            throw e
        } finally {
            watchdog.interrupt()
        }
        return sock
    }

    // Scans nearby devices and connects to each one until a peer proves it owns the PIN.
    // The friend's phone must be visible ("terlihat") and have MeshChat open. Two rounds
    // are tried, because a phone often becomes visible a few seconds late.
    @SuppressLint("MissingPermission")
    private fun connectByPin(want: String) {
        val adapter = bt ?: return
        if (!adapter.isEnabled) {
            say("[!] Bluetooth is off", YEL)
            return
        }
        if (Build.VERSION.SDK_INT in 23..30) {
            val lm = appCtx.getSystemService(Context.LOCATION_SERVICE) as LocationManager
            val on = lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
            if (!on) {
                say("[!] Nyalakan Lokasi dulu, lalu coba lagi", YEL)
                return
            }
        }
        synchronized(lockObj) {
            if (pinSearching) {
                say("[..] Pencarian PIN masih berjalan", DIM)
                return
            }
            pinSearching = true
        }
        // Devices that answered but belong to someone else are not tried again.
        val wrongPeer = HashSet<String>()
        try {
            for (round in 1..2) {
                val found = LinkedHashMap<String, BluetoothDevice>()
                val done = CountDownLatch(1)
                var started = false
                val receiver = object : BroadcastReceiver() {
                    override fun onReceive(c: Context?, i: Intent?) {
                        if (i?.action == BluetoothAdapter.ACTION_DISCOVERY_STARTED) {
                            started = true
                            return
                        }
                        if (i?.action == BluetoothAdapter.ACTION_DISCOVERY_FINISHED) {
                            if (started) done.countDown()
                            return
                        }
                        @Suppress("DEPRECATION")
                        val dev = i?.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                            ?: return
                        synchronized(found) { found[dev.address] = dev }
                    }
                }
                val filter = IntentFilter(BluetoothDevice.ACTION_FOUND)
                filter.addAction(BluetoothAdapter.ACTION_DISCOVERY_STARTED)
                filter.addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
                if (Build.VERSION.SDK_INT >= 33) {
                    appCtx.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
                } else {
                    appCtx.registerReceiver(receiver, filter)
                }
                try {
                    say(
                        if (round == 1) "[..] Mencari HP teman (HP teman harus terlihat)..."
                        else "[..] Mencari lagi...",
                        DIM
                    )
                    adapter.cancelDiscovery()
                    if (!adapter.startDiscovery()) {
                        say("[!] Pencarian gagal. Cek izin dan Lokasi", YEL)
                        return
                    }
                    done.await(15, TimeUnit.SECONDS)
                    adapter.cancelDiscovery()
                } finally {
                    appCtx.unregisterReceiver(receiver)
                }
                // Phones first. Headphones, keyboards and similar are skipped.
                val devices = (synchronized(found) { found.values.toList() } +
                    adapter.bondedDevices?.toList().orEmpty())
                    .distinctBy { it.address }
                    .filter { it.address !in wrongPeer && canRunMesh(it, false) }
                    .sortedBy {
                        if (it.bluetoothClass?.majorDeviceClass == BluetoothClass.Device.Major.PHONE) 0 else 1
                    }
                for ((n, dev) in devices.withIndex()) {
                    say("[..] Mencoba HP ${n + 1} dari ${devices.size}...", DIM)
                    val peer = try {
                        val sock = connectTimed(dev, 8_000L)
                        exchange(sock, isClient = true)
                    } catch (_: Exception) {
                        null
                    } ?: continue
                    // Only the peer's own key counts, never a forwarded contact.
                    if (cleanPin(pinOf(ub(peer))) == want && synchronized(contacts) { peer in contacts }) {
                        rememberPinPeer(dev.address)
                        sayFound(peer)
                        return
                    }
                    wrongPeer.add(dev.address)
                }
            }
            say("[!] PIN tidak ketemu. HP teman harus dekat, MeshChat terbuka, dan 'terlihat'", YEL)
        } catch (_: Exception) {
            say("[!] Pencarian gagal. Cek izin Bluetooth dan Lokasi", YEL)
        } finally {
            pinSearching = false
        }
    }

    fun send(text: String, targetKey: String?, onDone: () -> Unit) {
        Thread {
            // onDone frees the input box. It may run early (once the message is on screen),
            // so make sure it runs only once.
            var finished = false
            fun finish() {
                if (!finished) {
                    finished = true
                    onDone()
                }
            }
            var pendingItem: ChatItem? = null
            try {
                if (handlePinCommand(text)) return@Thread

                val payload = text.toByteArray(Charsets.UTF_8)
                if (payload.size > MAX_BYTES) {
                    say("[!] Message exceeds the $MAX_BYTES byte limit", YEL)
                    return@Thread
                }

                if (groupMode) {
                    val room = groupName
                    val pass = groupPass
                    if (pass.isEmpty()) {
                        say(NO_PASS_MSG, YEL)
                        return@Thread
                    }
                    // Sealing needs an encrypted room: the unlock code travels inside it.
                    val sealed = if (sealMode && pass.isNotEmpty()) MeshCrypto.seal(text) else null
                    sendGroupBody(room, pass, sealed?.body ?: text)
                    wakeMesh()
                    val who = if (pass.isNotEmpty()) "$room 🔒" else room
                    if (sealed != null) {
                        val sid = b64(sealed.id)
                        rememberSentSeal(sid, SentSeal(sealed.key, "", room))
                        pushItem(
                            ChatItem(
                                kind = 2, who = who, text = text, tag = GREEN,
                                sealId = sid, sealState = 1, code = b64(sealed.blob)
                            )
                        )
                    } else {
                        pushItem(ChatItem(kind = 2, who = who, text = text, tag = GREEN))
                    }
                    return@Thread
                }

                val recip = targetKey ?: return@Thread
                val sealed = if (sealMode) MeshCrypto.seal(text) else null
                // Plain direct messages appear immediately (with a "..." mark) while the
                // slow encryption runs; sealed ones keep the old order.
                val pend = if (sealed == null) {
                    ChatItem(kind = 2, who = label(recip), text = text, tag = GREEN, pending = true, peer = recip)
                        .also { pushItem(it); finish() }
                } else null
                pendingItem = pend
                val wrapped = wrapDirect(recip, sealed?.body ?: text)
                if (wrapped == null) {
                    if (pend != null) settlePending(pend, false)
                    return@Thread
                }
                putRelay(wrapped, relayKey(wrapped))
                wakeMesh()
                if (sealed != null) {
                    val sid = b64(sealed.id)
                    rememberSentSeal(sid, SentSeal(sealed.key, recip))
                    pushItem(
                        ChatItem(
                            kind = 2, who = label(recip), text = text, tag = GREEN,
                            sealId = sid, sealState = 1, code = b64(sealed.blob)
                        )
                    )
                } else if (pend != null) {
                    settlePending(pend, true, wireId(wrapped))
                }
            } catch (_: Exception) {
                pendingItem?.let { settlePending(it, false) }
                say("[!] Send failed", YEL)
            } finally {
                finish()
            }
        }.start()
    }

    // Turns a pending outgoing item into a normal one, or removes it when sending failed.
    private fun settlePending(p: ChatItem, ok: Boolean, pktId: String = "") {
        var changed = false
        synchronized(items) {
            val i = items.indexOfFirst { it === p }
            if (i >= 0) {
                if (ok) items[i] = p.copy(pending = false, pktId = pktId) else items.removeAt(i)
                changed = true
            }
        }
        if (changed) ui?.onItemsChanged()
    }

    // The packet id as it appears on the wire (same field the receiver reads).
    private fun wireId(line: String): String {
        val p = line.split("|")
        return if (p.size >= 9 && p[0] == "D") p[3] else p[0]
    }

    // My message with this wire id reached the contact: show the second check mark. Only
    // the contact the message was sent to can confirm it (the sender is signed).
    private fun handleAck(senderKey: String, id: String) {
        var changed = false
        synchronized(items) {
            val i = items.indexOfFirst {
                it.kind == 2 && it.pktId == id && it.peer == senderKey && !it.acked
            }
            if (i >= 0) {
                items[i] = items[i].copy(acked = true)
                changed = true
            }
        }
        if (changed) ui?.onItemsChanged()
    }

    // Tell the sender that a message arrived. Never for confirmations themselves, and
    // only to contacts that announced they understand them.
    private fun maybeAck(senderKey: String, id: String) {
        if (!ackOn || synchronized(contacts) { senderKey !in ackContacts }) return
        Thread {
            try {
                val wrapped = wrapDirect(senderKey, MeshCrypto.ACK_PREFIX + id) ?: return@Thread
                putRelay(wrapped, relayKey(wrapped))
                wakeMesh()
            } catch (_: Exception) {
            }
        }.start()
    }

    // Encrypts a direct-message body for one contact. Returns null (after telling the
    // user why) when the contact's keys are missing or unsupported.
    private fun wrapDirect(recip: String, body: String, carried: Boolean = false): String? {
        val recipDer = ub(recip)
        if (recipDer.isEmpty()) {
            say("[!] Invalid recipient key", YEL)
            return null
        }
        val recipientKeys = synchronized(contacts) {
            Triple(
                recip in versionedContacts,
                kemKeys[recip],
                kem1024Keys[recip]
            )
        }
        val kemVersion = if (usesKem1024(recip)) 1024 else 768
        val recipKem = (if (kemVersion == 1024) recipientKeys.third else recipientKeys.second)
            ?.let { ub(it) }
        val expectedLen = if (kemVersion == 1024) {
            MeshCrypto.KEM_1024_PUB_LEN
        } else {
            MeshCrypto.KEM_PUB_LEN
        }
        if (recipKem == null || recipKem.size != expectedLen) {
            say("[!] Contact has not sent an ML-KEM key yet (both phones must run the latest version)", YEL)
            return null
        }
        // Forward secrecy: use the contact's current epoch keys when they are known and fresh.
        val epoch = if (!carried && fsOn && recipientKeys.first) {
            synchronized(contactEpoch) { contactEpoch[recip] }
                ?.takeIf { EpochKeys.usable(it.created, System.currentTimeMillis()) }
        } else {
            null
        }
        return if (recipientKeys.first) {
            MeshCrypto.wrapVersioned(
                body, recipDer,
                if (epoch == null) recipKem else if (kemVersion == 1024) epoch.kem1024 else epoch.kem,
                ident.priv, ident.pubDer, kemVersion,
                useChaCha = usesChaChaForContact(recip), ttl = 6,
                pqPriv = if (pqKeyOf(recip) != null) ident.pqPriv else null,
                useGost = gostLayer && synchronized(contacts) { recip in gostContacts },
                recipEcdhDer = epoch?.ecDer ?: recipDer
            )
        } else {
            if (kemVersion == 1024) {
                say("[!] ML-KEM-1024 requires the contact to support protocol v2", YEL)
                return null
            }
            MeshCrypto.wrap(body, recipDer, recipKem, ident.priv, ident.pubDer, ttl = 6)
        }
    }

    // ---- Sealed messages (RAM only; keys are never saved) -----------------------------
    // recip is the contact for a direct message; room is set (and recip empty) for a group.
    private class SentSeal(val key: ByteArray, val recip: String, val room: String? = null)
    private class RecvSeal(val sender: String, val blob: ByteArray)
    private class PendingOpen(val sender: String, val key: ByteArray)

    private val sentSeals = LinkedHashMap<String, SentSeal>()
    private val recvSeals = LinkedHashMap<String, RecvSeal>()
    private val pendingOpens = LinkedHashMap<String, PendingOpen>()

    private fun rememberSentSeal(sid: String, seal: SentSeal) {
        synchronized(sentSeals) {
            sentSeals[sid] = seal
            while (sentSeals.size > SEAL_MAP_MAX) {
                sentSeals.remove(sentSeals.keys.first())
            }
        }
    }

    // Builds, signs and queues one group frame. The room is encrypted when it has a
    // passphrase; otherwise the text goes out as plain text (the app warns about that).
    private fun sendGroupBody(room: String, pass: String, text: String) {
        val body = if (pass.isNotEmpty()) {
            val isDouble = groupDoubleEncryption
            (if (isDouble) "E6:" else "E5:") +
                MeshCrypto.groupSealArgon2(room, pass, text, isDouble, gostLayer)
        } else {
            "P:" + b64(text.toByteArray(Charsets.UTF_8))
        }
        val ts = System.currentTimeMillis()
        val sig = MeshCrypto.signGroup(ident.priv, ident.pubDer, room, body, ts)
        val pqSig = PqSign.sign(
            ident.pqPriv, MeshCrypto.grpSigInput(ident.pubDer, room, body, ts)
        )
        val frame = "GRP|${b64(ident.pubDer)}|$room|$ts|$body|${b64(sig)}|${b64(pqSig)}"
        putRelay(frame)
        firstSeenGroup(frame)
    }

    // The sender releases the key of one sealed message to the recipient's device.
    // It can be sent again if the first one did not arrive.
    fun sendUnlock(sealId: String) {
        Thread {
            try {
                val sent = synchronized(sentSeals) { sentSeals[sealId] } ?: run {
                    say("[!] Unlock code is no longer available (the app was restarted)", YEL)
                    return@Thread
                }
                val openBody = MeshCrypto.openBody(ub(sealId), sent.key)
                if (sent.room != null) {
                    // Group: the code goes into the room, so everyone in it can open the message.
                    if (!groupMode || groupName != sent.room || groupPass.isEmpty()) {
                        say("[!] Join room ${sent.room} again to send the unlock code", YEL)
                        return@Thread
                    }
                    sendGroupBody(sent.room, groupPass, openBody)
                    replaceSealItem(sealId, 2) { it.copy(sealState = 2) }
                    say("[ok] Unlock code sent to room ${sent.room}", GREEN)
                    return@Thread
                }
                val wrapped = wrapDirect(sent.recip, openBody) ?: return@Thread
                putRelay(wrapped, relayKey(wrapped))
                replaceSealItem(sealId, 2) { it.copy(sealState = 2) }
                say("[ok] Unlock code sent to ${label(sent.recip)}", GREEN)
            } catch (_: Exception) {
                say("[!] Send failed", YEL)
            }
        }.start()
    }

    private fun replaceSealItem(sealId: String, kind: Int, change: (ChatItem) -> ChatItem) {
        var changed = false
        synchronized(items) {
            val i = items.indexOfFirst { it.sealId == sealId && it.kind == kind }
            if (i >= 0) {
                items[i] = change(items[i])
                changed = true
            }
        }
        if (changed) ui?.onItemsChanged()
    }

    private fun handleSealed(senderKey: String, id: ByteArray, blob: ByteArray, who: String? = null) {
        val sid = b64(id)
        val pending = synchronized(pendingOpens) { pendingOpens.remove(sid) }
        synchronized(recvSeals) {
            if (recvSeals.containsKey(sid)) return
            recvSeals[sid] = RecvSeal(senderKey, blob)
            while (recvSeals.size > SEAL_MAP_MAX) recvSeals.remove(recvSeals.keys.first())
        }
        val isVer = synchronized(verified) { senderKey in verified }
        // The unlock code can arrive before the message when relays reorder packets.
        val early = if (pending != null && pending.sender == senderKey) {
            MeshCrypto.unseal(id, pending.key, blob)
        } else {
            null
        }
        if (early != null) {
            lastMsg = early
            pushItem(
                ChatItem(
                    kind = 1, who = who ?: label(senderKey), text = early,
                    tag = if (isVer) GREEN else YEL, sealId = sid, sealState = 2
                )
            )
        } else {
            pushItem(
                ChatItem(
                    kind = 1, who = who ?: label(senderKey), text = b64(blob),
                    tag = if (isVer) GREEN else YEL, sealId = sid, sealState = 1
                )
            )
        }
    }

    private fun handleUnlock(senderKey: String, id: ByteArray, key: ByteArray) {
        val sid = b64(id)
        val seal = synchronized(recvSeals) { recvSeals[sid] }
        if (seal == null) {
            synchronized(pendingOpens) {
                pendingOpens[sid] = PendingOpen(senderKey, key)
                while (pendingOpens.size > SEAL_MAP_MAX) {
                    pendingOpens.remove(pendingOpens.keys.first())
                }
            }
            return
        }
        // Only the person who sent the sealed message can open it.
        if (seal.sender != senderKey) return
        val plain = MeshCrypto.unseal(id, key, seal.blob) ?: return
        lastMsg = plain
        replaceSealItem(sid, 1) { it.copy(text = plain, sealState = 2) }
    }

    // Dedupe key for direct packets: everything except the TTL. A forged packet that
    // reuses a real packet's ID therefore cannot block the real one.
    private fun relayKey(line: String): String? {
        val p = line.split("|")
        val joined = when {
            p.size == 6 -> "${p[0]}|${p[2]}|${p[3]}|${p[4]}|${p[5]}"
            p.size == 9 && p[0] == "D" && p[1] == "2" ->
                "${p[0]}|${p[1]}|${p[2]}|${p[3]}|${p[5]}|${p[6]}|${p[7]}|${p[8]}"
            p.size == 10 && p[0] == "D" && p[1] == "3" ->
                "${p[0]}|${p[1]}|${p[2]}|${p[3]}|${p[5]}|${p[6]}|${p[7]}|${p[8]}|${p[9]}"
            else -> return null
        }
        return b64(MessageDigest.getInstance("SHA-256").digest(joined.toByteArray(Charsets.UTF_8)))
    }

    private fun putRelay(line: String, customId: String? = null) {
        val id = customId ?: fpShort(b64(MessageDigest.getInstance("SHA-256").digest(line.toByteArray(Charsets.UTF_8))))
        synchronized(relayStore) {
            relayStore.put(id, line)
        }
    }

    // GRP|ecKey|room|timestamp|body|signature
    private fun handleGroupLine(line: String, p: List<String>) {
        val senderKey = p[1]
        val room = p[2]
        val ts = p[3].toLongOrNull() ?: return
        val body = p[4]

        val myRoom = groupName
        val pass = groupPass
        if (room != myRoom) return
        // Peers offer the same frame again on every connection: stop before the costly work.
        if (alreadySeenGroup(line)) return

        // The sender must prove possession of the EC key they claim.
        val senderDer = ub(senderKey)
        if (senderDer.isEmpty() || senderDer.size > 200) return
        val gsig = ub(p[5])
        if (gsig.isEmpty() || gsig.size > 100) return
        // Cheap freshness check first; the timestamp is also covered by the signature.
        if (!MeshCrypto.timestampFresh(ts)) return
        if (!MeshCrypto.verifyGroup(senderDer, room, body, ts, gsig)) return
        val pqSig = p.getOrNull(6)?.let { ub(it) } ?: ByteArray(0)
        val signed = MeshCrypto.grpSigInput(senderDer, room, body, ts)
        if (!PqSign.accepts(pqKeyOf(senderKey), signed, pqSig)) return

        // Every encrypted body costs a slow key derivation.
        var gateId: String? = null
        if (body.startsWith("E")) {
            if (pass.isEmpty()) return
            val id = b64(
                MessageDigest.getInstance("SHA-256")
                    .digest("$pass\u0000$line".toByteArray(Charsets.UTF_8))
            )
            if (!groupGate.admit(openPeer.get() ?: "?", id)) return
            gateId = id
        }
        // Reached with null only when the key does not open the body.
        fun rejected() { gateId?.let { groupGate.failed(it) } }

        val msgText: String
        if (body.startsWith("E6:") || body.startsWith("E5:")) {
            if (pass.isEmpty()) return
            msgText = MeshCrypto.groupOpenArgon2(
                myRoom, pass, body.substring(3), double = body.startsWith("E6:"), padded = true
            ) ?: return rejected()
        } else if (body.startsWith("E4:")) {
            if (pass.isEmpty()) return
            msgText = MeshCrypto.groupOpenArgon2(myRoom, pass, body.substring(3), double = true) ?: return rejected()
        } else if (body.startsWith("E2:")) {
            if (pass.isEmpty()) return
            msgText = MeshCrypto.groupOpenArgon2(myRoom, pass, body.substring(3), double = false) ?: return rejected()
        } else if (body.startsWith("E3:")) {
            if (pass.isEmpty()) return
            msgText = MeshCrypto.groupOpenLegacy(myRoom, pass, body.substring(3), double = true) ?: return rejected()
        } else if (body.startsWith("E:")) {
            if (pass.isEmpty()) return
            msgText = MeshCrypto.groupOpenLegacy(myRoom, pass, body.substring(2), double = false) ?: return rejected()
        } else {
            return
        }

        // A sealed message is longer than its text: the limit applies to the text inside.
        val limit = if (msgText.startsWith(MeshCrypto.SEAL_PREFIX)) MAX_SEALED_BODY else MAX_BYTES
        if (msgText.isEmpty() || msgText.toByteArray(Charsets.UTF_8).size > limit) return
        if (!firstSeenGroup(line)) return

        val whoLabel = "${cleanName(room).ifEmpty { room }} • ${fpShort(senderKey)}"
        MeshCrypto.parseSeal(msgText)?.let { (id, blob) ->
            // Only an encrypted room can carry sealed messages.
            if (pass.isNotEmpty()) handleSealed(senderKey, id, blob, whoLabel)
            return
        }
        MeshCrypto.parseOpen(msgText)?.let { (id, key) ->
            if (pass.isNotEmpty()) handleUnlock(senderKey, id, key)
            return
        }

        lastMsg = msgText
        val isVer = synchronized(verified) { senderKey in verified }
        pushItem(
            ChatItem(
                kind = 1,
                who = whoLabel,
                text = msgText,
                tag = if (isVer) GREEN else YEL
            )
        )
    }

    fun onWireLine(raw: String) {
        val line = raw.trim()
        if (line.isEmpty() || line.length > MAX_LINE_CHARS) return
        val p = line.split("|")
        when (p[0]) {
            "PUB" -> {
                // PUB|name|ecKey|mlKemKey|signature
                if (p.size == 5) learnContact(p[2], p[1], p[3], p[4])
            }
            "PUB2" -> {
                // PUB2|name|ecKey|mlKem768|mlKem1024|signature
                if (p.size == 6) learnContactV2(p[2], p[1], p[3], p[4], p[5])
            }
            "CAP" -> {
                if (p.size == 4) learnCapability(p)
            }
            "PUB3" -> {
                if (p.size == 6) learnPqKey(line, p)
            }
            "EPOCH" -> {
                if (p.size == 8) learnEpoch(line, p)
            }
            "GRP" -> {
                // GRP|ecKey|room|timestamp|body|signature[|mlDsaSignature]
                if (p.size in 6..7 && groupMode) {
                    handleGroupLine(line, p)
                }
            }
            else -> {
                val versioned = (p.size == 9 && p[0] == "D" && p[1] == "2") ||
                    (p.size == 10 && p[0] == "D" && p[1] == "3")
                if (!versioned && p.size != 6) return
                val pktId = p[if (versioned) 3 else 0]
                val ttlIndex = if (versioned) 4 else 1
                val ttl = p[ttlIndex].toIntOrNull() ?: return
                if (ttl < 0 || ttl > 16) return
                val rk = relayKey(line) ?: return

                val isNew = synchronized(relayStore) {
                    if (relayStore.contains(rk)) {
                        false
                    } else if (!takeOpenToken()) {
                        // Too many new packets at once (a flood). Not stored, so a real
                        // packet is handled when a peer offers it again a little later.
                        false
                    } else {
                        relayStore.put(rk, line)
                        true
                    }
                }
                if (!isNew) return
                wakeMesh()

                val opened = openAny(line)
                if (opened != null) {
                    // This packet is for us: do not forward it again (TTL 0).
                    synchronized(relayStore) {
                        if (versioned) {
                            val forwarded = p.toMutableList()
                            forwarded[ttlIndex] = "0"
                            relayStore.put(rk, forwarded.joinToString("|"))
                        } else {
                            relayStore.put(rk, listOf(pktId, "0", p[2], p[3], p[4], p[5]).joinToString("|"))
                        }
                    }
                    if (!firstSeenIn(seenDirect, rk, DIRECT_SEEN_MAX)) return

                    val senderKey = b64(opened.senderDer)
                    MeshCrypto.parseSeal(opened.text)?.let { (id, blob) ->
                        handleSealed(senderKey, id, blob)
                        return
                    }
                    MeshCrypto.parseOpen(opened.text)?.let { (id, key) ->
                        handleUnlock(senderKey, id, key)
                        return
                    }
                    MeshCrypto.parseAck(opened.text)?.let { id ->
                        handleAck(senderKey, id)
                        return
                    }
                    lastMsg = opened.text
                    val isVer = synchronized(verified) { senderKey in verified }
                    pushItem(
                        ChatItem(
                            kind = 1,
                            who = label(senderKey),
                            text = opened.text,
                            tag = if (isVer) GREEN else YEL
                        )
                    )
                    maybeAck(senderKey, pktId)
                }
            }
        }
    }

    @Volatile
    private var meshGen = 0

    @Volatile
    private var serverSock: android.bluetooth.BluetoothServerSocket? = null

    // A thread belongs to one start. After stop and start again, old threads see a new
    // generation and exit, so they never pile up next to the new ones.
    private fun meshActive(gen: Int) = !stopRequested && gen == meshGen

    // Wakes the client loop as soon as a new message is queued, so it does not wait out
    // the rest of its pause. Jitter, padding and encryption are unchanged.
    private val sendKick = java.util.concurrent.Semaphore(0)

    // The mesh loop runs every few seconds while something is going on and slowly when
    // nothing has happened for a while. Sending or receiving a new packet wakes it at once.
    @Volatile
    private var lastActivity = System.currentTimeMillis()

    private fun wakeMesh() {
        lastActivity = System.currentTimeMillis()
        sendKick.release()
    }

    private fun waitKick(ms: Long): Boolean = try {
        sendKick.tryAcquire(ms, java.util.concurrent.TimeUnit.MILLISECONDS)
        sendKick.drainPermits()
        true
    } catch (_: InterruptedException) {
        false
    }

    private fun sleepOk(ms: Long): Boolean = try {
        Thread.sleep(ms)
        true
    } catch (_: InterruptedException) {
        false
    }

    // Headphones, keyboards, watches and similar cannot run MeshChat. Trying them only
    // wastes about 10 seconds per round. Devices added by PIN are always tried.
    private fun canRunMesh(dev: BluetoothDevice, byPin: Boolean): Boolean {
        if (byPin) return true
        val major: Int = try {
            dev.bluetoothClass?.majorDeviceClass
        } catch (_: Exception) {
            null
        } ?: return true
        return when (major) {
            BluetoothClass.Device.Major.AUDIO_VIDEO,
            BluetoothClass.Device.Major.PERIPHERAL,
            BluetoothClass.Device.Major.IMAGING,
            BluetoothClass.Device.Major.WEARABLE,
            BluetoothClass.Device.Major.TOY,
            BluetoothClass.Device.Major.HEALTH -> false
            else -> true
        }
    }

    @SuppressLint("MissingPermission")
    fun startMesh() {
        val gen: Int
        synchronized(lockObj) {
            if (meshRunning) return
            meshRunning = true
            stopRequested = false
            gen = ++meshGen
        }
        val adapter = bt ?: run {
            synchronized(lockObj) { meshRunning = false }
            return
        }
        if (!adapter.isEnabled) {
            say("[!] Bluetooth is off. Will connect once it is on", YEL)
        } else {
            say("[..] Mesh RFCOMM active", DIM)
        }

        // Server: waits for incoming connections. It listens again after any failure
        // (Bluetooth turned off and on, missing permission granted later).
        Thread {
            var warned = false
            while (meshActive(gen)) {
                if (!adapter.isEnabled) {
                    if (!sleepOk(2000L)) break
                    continue
                }
                var server: android.bluetooth.BluetoothServerSocket? = null
                try {
                    val srv = adapter.listenUsingInsecureRfcommWithServiceRecord("meshchat", APP_UUID)
                    server = srv
                    serverSock = srv
                    warned = false
                    while (meshActive(gen)) {
                        val sock = srv.accept()
                        val addr = try { sock.remoteDevice.address } catch (_: Exception) { "?" }
                        if (!allowInbound(addr)) {
                            try { sock.close() } catch (_: Exception) {}
                            continue
                        }
                        if (!connSlots.tryAcquire()) {
                            try { sock.close() } catch (_: Exception) {}
                            continue
                        }
                        // One thread per connection, so a stalled peer cannot block the server.
                        Thread {
                            try {
                                exchange(sock, isClient = false)
                            } catch (_: Exception) {
                            } finally {
                                connSlots.release()
                            }
                        }.start()
                    }
                } catch (_: Exception) {
                    if (!meshActive(gen)) break
                    if (!warned) {
                        warned = true
                        say("[!] Bluetooth server socket failed, retrying", YEL)
                    }
                } finally {
                    try { server?.close() } catch (_: Exception) {}
                    if (serverSock === server) serverSock = null
                }
                if (meshActive(gen) && !sleepOk(1500L)) break
            }
        }.start()

        // Client: connects to paired devices and to devices added by PIN. A device that
        // does not answer is retried later with a growing pause, so it cannot slow
        // down the others.
        Thread {
            val fails = HashMap<String, Int>()
            val nextTry = HashMap<String, Long>()
            while (meshActive(gen)) {
                if (!adapter.isEnabled) {
                    if (!sleepOk(2000L)) break
                    continue
                }
                maintainEpochs()
                val pinSet = pinPeers()
                val devices = try {
                    val paired = adapter.bondedDevices?.toList().orEmpty()
                    val byPin = pinSet
                        .filter { a -> paired.none { it.address == a } }
                        .map { adapter.getRemoteDevice(it) }
                    paired + byPin
                } catch (_: Exception) {
                    emptyList()
                }
                for (dev in devices) {
                    if (!meshActive(gen) || pinSearching) break
                    if (!canRunMesh(dev, dev.address in pinSet)) continue
                    val now = System.currentTimeMillis()
                    if (now < (nextTry[dev.address] ?: 0L)) continue
                    var sock: BluetoothSocket? = null
                    var connected = false
                    try {
                        try { adapter.cancelDiscovery() } catch (_: Exception) {}
                        sock = connectTimed(dev, 10_000L)
                        connected = true
                        fails.remove(dev.address)
                        nextTry.remove(dev.address)
                        exchange(sock, isClient = true)
                    } catch (_: Exception) {
                        try { sock?.close() } catch (_: Exception) {}
                        if (!connected) {
                            val n = (fails[dev.address] ?: 0) + 1
                            fails[dev.address] = n
                            nextTry[dev.address] =
                                System.currentTimeMillis() + minOf(4000L * n, 30_000L)
                        }
                    }
                }
                val busy = System.currentTimeMillis() - lastActivity < ACTIVE_WINDOW_MS
                if (!waitKick(if (busy) 4000L else IDLE_WAIT_MS)) break
            }
        }.start()
    }

    fun stopMesh() {
        stopRequested = true
        synchronized(lockObj) {
            meshRunning = false
        }
        // accept() only returns when the socket is closed.
        try { serverSock?.close() } catch (_: Exception) {}
        serverSock = null
    }

    // Every new packet costs a decryption attempt (ECDH and ML-KEM), which a flooding
    // device could use to drain the battery. New packets are therefore limited to a burst
    // of OPEN_BURST and OPEN_PER_SEC after that, for all peers together. A normal chat
    // needs a few per minute; a phone catching up on a full queue is served over a few
    // exchanges.
    private val openLock = Any()
    private var openTokens = OPEN_BURST.toDouble()
    private var openLast = System.nanoTime()

    // The peer whose frames the current thread is handling (set in exchange()). Each peer
    // address has its own, smaller budget, so one flooding peer cannot use up the shared
    // budget above and keep honest peers from being served.
    private val openPeer = ThreadLocal<String?>()
    private val peerOpens = PeerBuckets(PEER_OPEN_BURST, PEER_OPEN_PER_SEC)

    private fun takeOpenToken(): Boolean {
        val peer = openPeer.get()
        if (peer != null && !peerOpens.tryTake(peer)) return false
        return takeGlobalOpenToken()
    }

    private fun takeGlobalOpenToken(): Boolean = synchronized(openLock) {
        val now = System.nanoTime()
        openTokens = minOf(OPEN_BURST.toDouble(), openTokens + (now - openLast) / 1e9 * OPEN_PER_SEC)
        openLast = now
        if (openTokens >= 1.0) {
            openTokens -= 1.0
            true
        } else {
            false
        }
    }

    // Per-peer limit on incoming connections, so one device cannot keep the server busy
    // and burn battery with decryption attempts. A normal peer connects about every 4
    // seconds (15 a minute), so the limit leaves plenty of room.
    private val inboundLog = HashMap<String, java.util.ArrayDeque<Long>>()

    private fun allowInbound(addr: String): Boolean {
        val now = System.currentTimeMillis()
        synchronized(inboundLog) {
            val q = inboundLog.getOrPut(addr) { java.util.ArrayDeque() }
            while (q.isNotEmpty() && now - q.peekFirst() > INBOUND_WINDOW_MS) q.pollFirst()
            if (q.size >= MAX_INBOUND_PER_WINDOW) return false
            q.addLast(now)
            if (inboundLog.size > 64) {
                inboundLog.entries.removeAll { it.value.isEmpty() || now - it.value.peekLast() > INBOUND_WINDOW_MS }
            }
            return true
        }
    }

    // Reads one line with a hard length limit (BufferedReader.readLine has none).
    // The clock (when given) starts when the first character of the line arrives, so a peer
    // that sends a line one byte at a time can be cut off (see exchange()).
    private fun readBoundedLine(r: java.io.BufferedReader, max: Int, clock: LineClock? = null): String? {
        val sb = StringBuilder()
        var started = false
        try {
            while (true) {
                val c = r.read()
                if (!started) {
                    clock?.lineStarted()
                    started = true
                }
                if (c < 0) return if (sb.isEmpty()) null else sb.toString()
                if (c == '\n'.code) return sb.toString()
                if (c != '\r'.code) sb.append(c.toChar())
                if (sb.length > max) throw java.io.IOException("line too long")
            }
        } finally {
            clock?.lineDone()
        }
    }

    private fun exchange(socket: BluetoothSocket, isClient: Boolean): String? {
        // Bluetooth sockets have no read timeout, so a watchdog closes the socket when
        // the exchange takes too long (stalled or slow-drip peer), or when one single line
        // takes longer than LINE_TIMEOUT_MS to arrive once it has started.
        val clock = LineClock()
        val deadlineNs = System.nanoTime() + EXCHANGE_TIMEOUT_MS * 1_000_000L
        val watchdog = Thread {
            try {
                while (System.nanoTime() < deadlineNs && !clock.stalled(LINE_TIMEOUT_MS)) {
                    Thread.sleep(WATCHDOG_POLL_MS)
                }
                try { socket.close() } catch (_: Exception) {}
            } catch (_: InterruptedException) {
            }
        }
        watchdog.isDaemon = true
        watchdog.start()
        // takeOpenToken() runs on this thread while frames are handled and needs to know
        // which peer is sending them.
        openPeer.set(try { socket.remoteDevice.address } catch (_: Exception) { "?" })
        try {
            return exchangeInner(socket, isClient, clock)
        } finally {
            openPeer.remove()
            watchdog.interrupt()
        }
    }

    // My identity announcement (PUB, PUB2, PUB3 and the capability frames). They only
    // restate my public keys and name, signed with my keys, and carry no time, so they
    // are built once and reused until the name or the confirmation switch changes.
    // Signing them again on every connection (including a ML-DSA-65 signature) used up
    // battery for nothing.
    private val announceLock = Any()
    private var announceKey = ""
    private var announceText = ""

    private fun announceFrames(): String {
        val myName = username
        if (fsOn) maintainEpochs()
        val epoch = if (fsOn) synchronized(epochKeys) { epochKeys.maxByOrNull { it.createdMs } } else null
        val key = "$myName|$ackOn|${b64(ident.pubDer)}|${epoch?.createdMs}"
        synchronized(announceLock) {
            if (key != announceKey) {
                val sb = StringBuilder()
                val mySig = MeshCrypto.signPub(ident.priv, myName, ident.pubDer, ident.kemPub)
                sb.append("PUB|$myName|${b64(ident.pubDer)}|${b64(ident.kemPub)}|${b64(mySig)}\n")
                val myV2Sig = MeshCrypto.signPubV2(
                    ident.priv, myName, ident.pubDer, ident.kemPub, ident.kem1024Pub
                )
                sb.append(
                    "PUB2|$myName|${b64(ident.pubDer)}|${b64(ident.kemPub)}|" +
                        "${b64(ident.kem1024Pub)}|${b64(myV2Sig)}\n"
                )

                val pqData = MeshCrypto.pubPqSigInput(myName, ident.pubDer, ident.pqPub)
                sb.append(
                    "PUB3|$myName|${b64(ident.pubDer)}|${b64(ident.pqPub)}|" +
                        "${b64(MeshCrypto.signPubPq(ident.priv, pqData))}|" +
                        "${b64(PqSign.sign(ident.pqPriv, pqData))}\n"
                )

                val capSig = MeshCrypto.signPubPq(ident.priv, gostCapInput(ident.pubDer))
                sb.append("CAP|${b64(ident.pubDer)}|gost|${b64(capSig)}\n")
                if (ackOn) {
                    val ackSig = MeshCrypto.signPubPq(ident.priv, ackCapInput(ident.pubDer))
                    sb.append("CAP|${b64(ident.pubDer)}|ack|${b64(ackSig)}\n")
                }
                if (epoch != null) {
                    val input = EpochKeys.announceInput(
                        ident.pubDer, epoch.createdMs, epoch.ecPubDer, epoch.kemPub, epoch.kem1024Pub
                    )
                    sb.append(
                        "EPOCH|${b64(ident.pubDer)}|${epoch.createdMs}|${b64(epoch.ecPubDer)}|" +
                            "${b64(epoch.kemPub)}|${b64(epoch.kem1024Pub)}|" +
                            "${b64(MeshCrypto.signPubPq(ident.priv, input))}|" +
                            "${b64(PqSign.sign(ident.pqPriv, input))}\n"
                    )
                }
                announceText = sb.toString()
                announceKey = key
            }
            return announceText
        }
    }

    // Returns the key in the peer's first PUB frame, which is the peer's own.
    private fun exchangeInner(socket: BluetoothSocket, isClient: Boolean, clock: LineClock): String? {
        var peerKey: String? = null
        socket.use { sock ->
            val writer = sock.outputStream.bufferedWriter(Charsets.UTF_8)
            val reader = sock.inputStream.bufferedReader(Charsets.UTF_8)

            fun pushFrames() {
                writer.write(announceFrames())

                // Forward the contacts we know, with their original signatures.
                val contactSnap = if (shareContactDirectory) {
                    synchronized(contacts) {
                        contacts.entries.mapNotNull { e ->
                            val kem = kemKeys[e.key]
                            val sg = pubSigs[e.key]
                            val kem1024 = kem1024Keys[e.key]
                            val sigV2 = pubV2Sigs[e.key]
                            if (kem != null && sg != null) {
                                listOf(e.key, e.value, kem, sg, kem1024.orEmpty(), sigV2.orEmpty())
                            } else null
                        }
                    }
                } else emptyList()
                for (c in contactSnap) {
                    writer.write("PUB|${c[1]}|${c[0]}|${c[2]}|${c[3]}\n")
                    if (c[4].isNotEmpty() && c[5].isNotEmpty()) {
                        writer.write("PUB2|${c[1]}|${c[0]}|${c[2]}|${c[4]}|${c[5]}\n")
                    }
                }

                if (shareContactDirectory) {
                    val frames = synchronized(contacts) { pqFrames.values.toList() }
                    for (frame in frames) writer.write("$frame\n")
                }

                // One random pause per connection, before any queued message. A pause per
                // message could exceed EXCHANGE_TIMEOUT_MS with a full queue.
                val delay = Jitter.delayMs(jitterLevel)
                if (delay > 0 && synchronized(relayStore) { relayStore.isNotEmpty() }) {
                    writer.flush()
                    Thread.sleep(delay)
                }

                val relaySnap = synchronized(relayStore) { relayStore.snapshot() }
                for (rawLine in relaySnap) {
                    val parts = rawLine.split("|")
                    if (parts[0] == "GRP") {
                        // Do not forward group frames that are already outside the time window.
                        val gts = parts.getOrNull(3)?.toLongOrNull()
                        if (parts.size in 6..7 && gts != null && MeshCrypto.timestampFresh(gts)) {
                            writer.write("$rawLine\n")
                        }
                    } else if (
                        parts.size == 6 ||
                        (parts.size == 9 && parts[0] == "D" && parts[1] == "2") ||
                        (parts.size == 10 && parts[0] == "D" && parts[1] == "3")
                    ) {
                        val ttlIndex = if (parts.size >= 9) 4 else 1
                        // A relay can write any TTL into a packet it forwards, so never
                        // pass on more hops than this app itself ever sends.
                        val ttl = minOf(parts[ttlIndex].toIntOrNull() ?: 0, MAX_RELAY_TTL)
                        if (ttl > 0) {
                            val nextParts = parts.toMutableList()
                            nextParts[ttlIndex] = (ttl - 1).toString()
                            val nextLine = nextParts.joinToString("|")
                            writer.write("$nextLine\n")
                        }
                    }
                }
                writer.write("END\n")
                writer.flush()
            }

            fun pullFrames() {
                var frames = 0
                while (frames < MAX_FRAMES) {
                    val line = readBoundedLine(reader, MAX_LINE_CHARS, clock) ?: break
                    if (line == "END") break
                    frames++
                    // One malformed line must not abort the whole exchange.
                    try {
                        if (peerKey == null && line.startsWith("PUB|")) {
                            peerKey = line.split("|").getOrNull(2)
                        }
                        onWireLine(line)
                    } catch (_: Exception) {
                    }
                }
            }

            if (isClient) {
                pushFrames()
                pullFrames()
            } else {
                pullFrames()
                pushFrames()
            }
        }
        return peerKey
    }

    companion object {
        // Safety limits (see the comments where they are used).
        private const val MAX_CONTACTS = 500
        private const val MAX_CONNS = 3
        private const val MAX_RELAY_TTL = 6
        private const val RELAY_MAX_ENTRIES = 256
        // Messages older than 12 hours are refused (see MeshCrypto), so a packet that has been
        // queued here for more than that, plus an hour of margin, is useless to every phone.
        private const val RELAY_MAX_AGE_MS = 13L * 60 * 60 * 1000
        private const val ACTIVE_WINDOW_MS = 120_000L
        private const val OPEN_BURST = 128
        private const val OPEN_PER_SEC = 4.0
        private const val IDLE_WAIT_MS = 15_000L
        private const val INBOUND_WINDOW_MS = 60_000L
        private const val MAX_INBOUND_PER_WINDOW = 40
        private const val EXCHANGE_TIMEOUT_MS = 60_000L
        // One line (at most MAX_LINE_CHARS, 16 KB) must finish arriving within this time
        // after its first character. Normal Bluetooth moves that in well under a second.
        private const val LINE_TIMEOUT_MS = 15_000L
        private const val WATCHDOG_POLL_MS = 1_000L
        // New packets one peer address may offer: a burst, then a steady rate. Half of
        // the shared burst and half of the shared rate (OPEN_BURST, OPEN_PER_SEC).
        private const val PEER_OPEN_BURST = 64
        private const val PEER_OPEN_PER_SEC = 2.0
        private const val MAX_LINE_CHARS = 16 * 1024
        private const val SEAL_MAP_MAX = 256
        // 4000 bytes of text, padded and encrypted, as a sealed body.
        private const val MAX_SEALED_BODY = 8000
        private const val NO_PASS_MSG =
            "[!] Isi frasa sandi grup dulu. Pesan grup wajib terenkripsi"
        private const val KEY_CARD_PREFIX = "MC-KEY:"
        private const val TEXT_MSG_PREFIX = "MC-MSG:"
        private const val MAX_FRAMES = 1000
        private const val DIRECT_SEEN_MAX = 2048
        private const val HOUR_MS = 60L * 60 * 1000
        // Accepted message age is 12 hours; keep one more hour so edges never replay.
        private const val SEEN_KEEP_HOURS = 13L

        @Volatile
        private var instance: Core? = null

        fun get(context: Context): Core =
            instance ?: synchronized(this) {
                instance ?: Core(context.applicationContext).also { instance = it }
            }
    }
}
