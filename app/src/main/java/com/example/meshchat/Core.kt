package com.example.meshchat

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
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
import javax.crypto.spec.SecretKeySpec

data class IdentityBundle(
    val priv: PrivateKey,
    val pubDer: ByteArray,
    val bundle: ByteArray,
    val kemPriv: MLKEMPrivateKeyParameters,
    val kemPub: ByteArray
)

// Hasil membuka pesan pribadi yang tanda tangannya sudah valid.
class DirectMsg(val text: String, val senderDer: ByteArray)

object MeshCrypto {
    private const val GROUP_PBKDF2_ITER = 100_000
    private const val MSG_SIG_TAG = "meshchat-msg-v1"
    private const val PUB_SIG_TAG = "meshchat-pub-v1"
    private const val GRP_SIG_TAG = "meshchat-grp-v1"

    // Ukuran ML-KEM-768 (FIPS 203).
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

    // ---------- tanda tangan frame PUB dan GRP ----------

    private fun pubSigInput(name: String, ecDer: ByteArray, kemPub: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, PUB_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, name.toByteArray(Charsets.UTF_8))
        putBlock(out, ecDer)
        putBlock(out, kemPub)
        return out.toByteArray()
    }

    private fun grpSigInput(senderDer: ByteArray, room: String, body: String): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, GRP_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, senderDer)
        putBlock(out, room.toByteArray(Charsets.UTF_8))
        putBlock(out, body.toByteArray(Charsets.UTF_8))
        return out.toByteArray()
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

    fun signGroup(priv: PrivateKey, senderDer: ByteArray, room: String, body: String): ByteArray =
        signData(priv, grpSigInput(senderDer, room, body))

    fun verifyGroup(senderDer: ByteArray, room: String, body: String, sig: ByteArray): Boolean =
        verifyData(senderDer, grpSigInput(senderDer, room, body), sig)

    // ---------- derivasi kunci hibrida ----------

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

    // HKDF-SHA256: kunci AES diturunkan dari rahasia ECDH + rahasia ML-KEM.
    // Aman selama salah satu dari keduanya belum bisa dipecahkan.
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

    // ---------- helper blok berawalan panjang (2 byte) ----------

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

    // Data yang ditandatangani: terikat ke ID paket, penerima, pengirim, dan isi pesan.
    private fun sigInput(
        id: ByteArray,
        recipDer: ByteArray,
        senderDer: ByteArray,
        body: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        putBlock(out, MSG_SIG_TAG.toByteArray(Charsets.UTF_8))
        putBlock(out, id)
        putBlock(out, recipDer)
        putBlock(out, senderDer)
        putBlock(out, body)
        return out.toByteArray()
    }

    // Format paket: id|ttl|ephPub|kemCt|iv|ct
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
        val id = ByteArray(4).also { rnd.nextBytes(it) }
        val body = text.toByteArray(Charsets.UTF_8)

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(senderPriv)
        signer.update(sigInput(id, recipDer, senderPubDer, body))
        val sig = signer.sign()

        val inner = ByteArrayOutputStream()
        putBlock(inner, senderPubDer)
        putBlock(inner, sig)
        putBlock(inner, body)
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
            if (idBytes.isEmpty() || ephPub.isEmpty() || kemCt.size != KEM_CT_LEN ||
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
            if (senderDer.isEmpty() || senderDer.size > 200) return null
            if (sig.isEmpty() || sig.size > 100) return null

            val senderPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(senderDer))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(senderPub)
            verifier.update(sigInput(idBytes, myPubDer, senderDer, body))
            if (!verifier.verify(sig)) return null

            DirectMsg(String(body, Charsets.UTF_8), senderDer)
        } catch (_: Exception) {
            null
        }
    }

    // ---------- enkripsi grup ----------

    // PBKDF2-HMAC-SHA256 manual (satu blok 32 byte), aman dipakai di Android API 23+.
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
            .digest("meshchat-grp-v1:$name".toByteArray(Charsets.UTF_8))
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

    // Kunci publik ML-KEM tiap kontak (base64), dikunci dengan lock yang sama seperti contacts.
    private val kemKeys = LinkedHashMap<String, String>()

    // Tanda tangan frame PUB tiap kontak (base64), supaya bisa diteruskan ke perangkat lain.
    private val pubSigs = LinkedHashMap<String, String>()
    val verified = LinkedHashSet<String>()
    private val relayStore = LinkedHashMap<String, String>()

    // Dedupe: simpan hash pesan yang sudah pernah diproses (grup dan pribadi).
    private val seenGroup = LinkedHashSet<String>()
    private val seenDirect = LinkedHashSet<String>()

    private fun firstSeenIn(set: LinkedHashSet<String>, text: String): Boolean {
        val id = b64(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))
        synchronized(set) {
            if (!set.add(id)) return false
            while (set.size > 512) {
                set.remove(set.first())
            }
            return true
        }
    }

    private fun firstSeenGroup(line: String): Boolean = firstSeenIn(seenGroup, line)

    // Cache kunci grup supaya PBKDF2 (berat) tidak diulang untuk tiap pesan.
    @Volatile
    private var groupKeyCache: Triple<String, String, SecretKeySpec>? = null

    private fun groupKeyFor(name: String, pass: String): SecretKeySpec {
        val c = groupKeyCache
        if (c != null && c.first == name && c.second == pass) return c.third
        val k = MeshCrypto.deriveGroupKey(name, pass)
        groupKeyCache = Triple(name, pass, k)
        return k
    }

    @Volatile
    var lastMsg: String = ""

    @Volatile
    var groupMode: Boolean = false

    @Volatile
    var groupName: String = "mesh-room"

    @Volatile
    var groupPass: String = ""

    @Volatile
    var themeIdx: Int = 0

    // Indeks warna aksen (ACCENTS). -1 = warna bawaan tema.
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
        }
    }

    private fun getOrCreateWrapperKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "meshchat_id_wrap_v1"
        val existing = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        kg.init(spec)
        return kg.generateKey()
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
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateWrapperKey(), GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    private fun loadOrCreateIdentity(): IdentityBundle {
        // ----- kunci EC (identitas + tanda tangan) -----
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

        // ----- kunci ML-KEM-768 (pertukaran kunci tahan kuantum) -----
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
            prefs.edit()
                .putString("sealed_kem_priv", sealPrivKey(kPriv.encoded))
                .putString("kem_pub", b64(kemPub))
                .apply()
        } else {
            kemPriv = MeshCrypto.kemPrivFromBytes(kemPrivBytes)
            kemPub = kemPubBytes
        }

        val privKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(finalPriv))
        val digest = MessageDigest.getInstance("SHA-256").digest(finalPub)
        return IdentityBundle(
            priv = privKey,
            pubDer = finalPub,
            bundle = digest,
            kemPriv = kemPriv,
            kemPub = kemPub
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
        ui?.onItem(item)
    }

    fun clearUnread() {
    }

    fun cleanName(raw: String): String =
        raw.replace("|", " ")
            .replace("\n", " ")
            .replace("\r", " ")
            .trim()
            .take(32)

    fun label(key: String): String {
        val nm = synchronized(contacts) { contacts[key] } ?: fpShort(key)
        val mark = if (synchronized(verified) { key in verified }) " ✓" else ""
        return "$nm$mark"
    }

    fun updateGroupMode(enabled: Boolean) {
        groupMode = enabled
        prefs.edit().putBoolean("group_mode", enabled).apply()
    }

    fun setGroup(name: String, pass: String): Boolean {
        val clean = cleanName(name).ifEmpty { "mesh-room" }
        if (pass.isNotEmpty() && pass.length < MIN_GROUP_PASS) {
            say("[!] Passphrase minimal $MIN_GROUP_PASS karakter", YEL)
            return false
        }
        groupName = clean
        groupPass = pass
        groupKeyCache = null
        prefs.edit().putString("group_name", clean).apply()
        say("[ok] Grup: $clean", GREEN)
        if (pass.isEmpty()) {
            say("[!] Tanpa passphrase, pesan grup TIDAK terenkripsi", YEL)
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

    // Kontak hanya diterima kalau frame PUB-nya ditandatangani oleh kunci EC pemiliknya.
    fun learnContact(key: String, rawName: String, kemKey: String, sigB64: String) {
        val cleanKey = key.trim()
        if (cleanKey.isEmpty() || cleanKey == b64(ident.pubDer)) return

        // Nama harus sudah bersih persis seperti yang ditandatangani pengirim.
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
            say("[+] Kontak: $name", GREEN)
        }
    }

    fun send(text: String, targetKey: String?, onDone: () -> Unit) {
        Thread {
            try {
                val payload = text.toByteArray(Charsets.UTF_8)
                if (payload.size > MAX_BYTES) {
                    say("[!] Pesan melebihi batas $MAX_BYTES byte", YEL)
                    return@Thread
                }

                if (groupMode) {
                    val room = groupName
                    val pass = groupPass
                    val body = if (pass.isNotEmpty()) {
                        "E:" + MeshCrypto.groupSeal(groupKeyFor(room, pass), room, text)
                    } else {
                        "P:" + b64(payload)
                    }
                    val sig = MeshCrypto.signGroup(ident.priv, ident.pubDer, room, body)
                    val frame = "GRP|${b64(ident.pubDer)}|$room|$body|${b64(sig)}"
                    putRelay(frame)
                    firstSeenGroup(frame)
                    val who = if (pass.isNotEmpty()) "$room 🔒" else room
                    pushItem(ChatItem(kind = 2, who = who, text = text, tag = GREEN))
                    return@Thread
                }

                val recip = targetKey ?: return@Thread
                val recipDer = ub(recip)
                if (recipDer.isEmpty()) {
                    say("[!] Kunci tujuan tidak valid", YEL)
                    return@Thread
                }

                val recipKem = synchronized(contacts) { kemKeys[recip] }?.let { ub(it) }
                if (recipKem == null || recipKem.size != MeshCrypto.KEM_PUB_LEN) {
                    say("[!] Kontak belum mengirim kunci ML-KEM (kedua HP harus versi terbaru)", YEL)
                    return@Thread
                }

                val wrapped = MeshCrypto.wrap(text, recipDer, recipKem, ident.priv, ident.pubDer, ttl = 6)
                val pktId = wrapped.substringBefore("|")
                putRelay(wrapped, pktId)
                pushItem(ChatItem(kind = 2, who = label(recip), text = text, tag = GREEN))
            } catch (e: Exception) {
                say("[!] Gagal mengirim: ${e.message}", YEL)
            } finally {
                onDone()
            }
        }.start()
    }

    private fun putRelay(line: String, customId: String? = null) {
        val id = customId ?: fpShort(b64(MessageDigest.getInstance("SHA-256").digest(line.toByteArray(Charsets.UTF_8))))
        synchronized(relayStore) {
            relayStore[id] = line
            while (relayStore.size > 256) {
                val firstKey = relayStore.keys.firstOrNull() ?: break
                relayStore.remove(firstKey)
            }
        }
    }

    // GRP|kunciEC|room|body|tandatangan
    private fun handleGroupLine(line: String, p: List<String>) {
        val senderKey = p[1]
        val room = p[2]
        val body = p[3]

        val myRoom = groupName
        val pass = groupPass
        if (room != myRoom) return

        // Pengirim harus terbukti memegang kunci EC yang dia klaim.
        val senderDer = ub(senderKey)
        if (senderDer.isEmpty() || senderDer.size > 200) return
        val gsig = ub(p[4])
        if (gsig.isEmpty() || gsig.size > 100) return
        if (!MeshCrypto.verifyGroup(senderDer, room, body, gsig)) return

        val msgText: String
        if (body.startsWith("E:")) {
            if (pass.isEmpty()) return
            val key = groupKeyFor(myRoom, pass)
            msgText = MeshCrypto.groupOpen(key, room, body.substring(2)) ?: return
        } else if (body.startsWith("P:")) {
            if (pass.isNotEmpty()) return
            val bytes = ub(body.substring(2))
            if (bytes.isEmpty() || bytes.size > MAX_BYTES) return
            msgText = String(bytes, Charsets.UTF_8)
        } else {
            return
        }

        if (msgText.isEmpty() || msgText.toByteArray(Charsets.UTF_8).size > MAX_BYTES) return
        if (!firstSeenGroup(line)) return

        lastMsg = msgText
        val isVer = synchronized(verified) { senderKey in verified }
        val whoLabel = "${cleanName(room).ifEmpty { room }} • ${fpShort(senderKey)}"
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
        if (line.isEmpty() || line.length > MAX_BYTES * 2 + 2048) return
        val p = line.split("|")
        when (p[0]) {
            "PUB" -> {
                // PUB|nama|kunciEC|kunciML-KEM|tandatangan
                if (p.size == 5) learnContact(p[2], p[1], p[3], p[4])
            }
            "GRP" -> {
                // GRP|kunciEC|room|body|tandatangan
                if (p.size == 5 && groupMode) {
                    handleGroupLine(line, p)
                }
            }
            else -> {
                // id|ttl|ephPub|kemCt|iv|ct
                if (p.size != 6) return
                val pktId = p[0]
                val ttl = p[1].toIntOrNull() ?: return
                if (ttl < 0 || ttl > 16) return

                val isNew = synchronized(relayStore) {
                    if (relayStore.containsKey(pktId)) {
                        false
                    } else {
                        relayStore[pktId] = line
                        while (relayStore.size > 256) {
                            val firstKey = relayStore.keys.firstOrNull() ?: break
                            relayStore.remove(firstKey)
                        }
                        true
                    }
                }
                if (!isNew) return

                val opened = MeshCrypto.open(line, ident.priv, ident.kemPriv, ident.pubDer)
                if (opened != null) {
                    // Paket ini untuk kita: jangan diteruskan lagi (TTL 0).
                    synchronized(relayStore) {
                        relayStore[pktId] = listOf(pktId, "0", p[2], p[3], p[4], p[5]).joinToString("|")
                    }
                    if (!firstSeenIn(seenDirect, "$pktId|${p[2]}|${p[3]}|${p[4]}|${p[5]}")) return

                    lastMsg = opened.text
                    val senderKey = b64(opened.senderDer)
                    val isVer = synchronized(verified) { senderKey in verified }
                    pushItem(
                        ChatItem(
                            kind = 1,
                            who = label(senderKey),
                            text = opened.text,
                            tag = if (isVer) GREEN else YEL
                        )
                    )
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun startMesh() {
        synchronized(lockObj) {
            if (meshRunning) return
            meshRunning = true
            stopRequested = false
        }
        val adapter = bt ?: run {
            synchronized(lockObj) { meshRunning = false }
            return
        }
        if (!adapter.isEnabled) {
            say("[!] Bluetooth nonaktif", YEL)
            synchronized(lockObj) { meshRunning = false }
            return
        }

        say("[..] Mesh RFCOMM aktif", DIM)

        Thread {
            try {
                val server = adapter.listenUsingInsecureRfcommWithServiceRecord("meshchat", APP_UUID)
                while (!stopRequested) {
                    try {
                        val sock = server.accept()
                        exchange(sock, isClient = false)
                    } catch (_: Exception) {
                        if (stopRequested) break
                    }
                }
                try { server.close() } catch (_: Exception) {}
            } catch (e: Exception) {
                say("[!] Server socket: ${e.message}", YEL)
            } finally {
                synchronized(lockObj) { meshRunning = false }
            }
        }.start()

        Thread {
            while (!stopRequested) {
                val bonded = try {
                    adapter.bondedDevices?.toList().orEmpty()
                } catch (_: Exception) {
                    emptyList()
                }
                for (dev in bonded) {
                    if (stopRequested) break
                    try {
                        adapter.cancelDiscovery()
                        val sock: BluetoothSocket = dev.createInsecureRfcommSocketToServiceRecord(APP_UUID)
                        sock.connect()
                        exchange(sock, isClient = true)
                    } catch (_: Exception) {
                    }
                }
                try {
                    Thread.sleep(8000L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }.start()
    }

    fun stopMesh() {
        stopRequested = true
        synchronized(lockObj) {
            meshRunning = false
        }
    }

    private fun exchange(socket: BluetoothSocket, isClient: Boolean) {
        socket.use { sock ->
            val writer = sock.outputStream.bufferedWriter(Charsets.UTF_8)
            val reader = sock.inputStream.bufferedReader(Charsets.UTF_8)

            fun pushFrames() {
                val myName = cleanName(
                    try {
                        @Suppress("DEPRECATION")
                        bt?.name ?: "Node"
                    } catch (_: Exception) {
                        "Node"
                    }
                ).ifEmpty { "Node" }
                val mySig = MeshCrypto.signPub(ident.priv, myName, ident.pubDer, ident.kemPub)
                writer.write("PUB|$myName|${b64(ident.pubDer)}|${b64(ident.kemPub)}|${b64(mySig)}\n")

                // Teruskan kontak yang kita kenal, lengkap dengan tanda tangan aslinya.
                val contactSnap = synchronized(contacts) {
                    contacts.entries.mapNotNull { e ->
                        val kem = kemKeys[e.key]
                        val sg = pubSigs[e.key]
                        if (kem != null && sg != null) listOf(e.key, e.value, kem, sg) else null
                    }
                }
                for (c in contactSnap) {
                    writer.write("PUB|${c[1]}|${c[0]}|${c[2]}|${c[3]}\n")
                }

                val relaySnap = synchronized(relayStore) { relayStore.values.toList() }
                for (rawLine in relaySnap) {
                    val parts = rawLine.split("|")
                    if (parts.size == 6) {
                        val ttl = parts[1].toIntOrNull() ?: 0
                        if (ttl > 0) {
                            val nextLine = listOf(
                                parts[0],
                                (ttl - 1).toString(),
                                parts[2],
                                parts[3],
                                parts[4],
                                parts[5]
                            ).joinToString("|")
                            writer.write("$nextLine\n")
                        }
                    } else if (parts.size == 5 && parts[0] == "GRP") {
                        writer.write("$rawLine\n")
                    }
                }
                writer.write("END\n")
                writer.flush()
            }

            fun pullFrames() {
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line == "END") break
                    onWireLine(line)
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
    }

    companion object {
        @Volatile
        private var instance: Core? = null

        fun get(context: Context): Core =
            instance ?: synchronized(this) {
                instance ?: Core(context.applicationContext).also { instance = it }
            }
    }
}
