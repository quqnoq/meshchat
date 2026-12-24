package com.example.meshchat.desktop

import com.example.meshchat.*
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

const val KEY_CARD = "MC-KEY:"
const val TEXT_MSG = "MC-MSG:"

class Contact(
    val key: String, var name: String, var kem: ByteArray, var kem1024: ByteArray,
    var pq: ByteArray, var gost: Boolean, var verified: Boolean
)

class Opened(val text: String, val from: String, val verified: Boolean)

// My keys and contacts, kept in one file on the flash disk. The whole file is encrypted
// with a key derived from the password (Argon2id), so a lost disk does not give them away
// as long as the password is strong.
class Vault private constructor(private val file: File, private var password: ByteArray) {
    lateinit var name: String
    private lateinit var priv: PrivateKey
    private lateinit var privRaw: ByteArray
    lateinit var pubDer: ByteArray
    private lateinit var kemPriv: ByteArray
    private lateinit var kemPub: ByteArray
    private lateinit var kem1024Priv: ByteArray
    private lateinit var kem1024Pub: ByteArray
    private lateinit var pqPriv: ByteArray
    lateinit var pqPub: ByteArray
    val contacts = LinkedHashMap<String, Contact>()
    private var seen: Set<String> = emptySet()

    fun keyCard(): String {
        val pqData = MeshCrypto.pubPqSigInput(name, pubDer, pqPub)
        val me = b64(pubDer)
        val frames = listOf(
            "PUB|$name|$me|${b64(kemPub)}|${b64(MeshCrypto.signPub(priv, name, pubDer, kemPub))}",
            "PUB2|$name|$me|${b64(kemPub)}|${b64(kem1024Pub)}|" +
                b64(MeshCrypto.signPubV2(priv, name, pubDer, kemPub, kem1024Pub)),
            "PUB3|$name|$me|${b64(pqPub)}|${b64(MeshCrypto.signPubPq(priv, pqData))}|" +
                b64(PqSign.sign(pqPriv, pqData)),
            "CAP|$me|gost|${b64(MeshCrypto.signPubPq(priv, gostInput(pubDer)))}"
        )
        return KEY_CARD + b64(frames.joinToString("\n").toByteArray(Charsets.UTF_8))
    }

    // Adds or refreshes a contact from a pasted key card. Every part must carry a valid
    // signature of the same EC key. The first ML-DSA key seen for a contact is kept.
    fun addContact(clip: String): Contact? {
        if (!clip.contains(KEY_CARD)) return null
        val data = clip.substringAfter(KEY_CARD).filterNot { it.isWhitespace() }
        val frames = String(ub(data), Charsets.UTF_8).lines().map { it.split("|") }
        val p = frames.firstOrNull { it[0] == "PUB2" && it.size == 6 } ?: return null
        val cardName = p[1]
        val key = p[2]
        val der = ub(key)
        val kem = ub(p[3])
        val kem1024 = ub(p[4])
        if (cardName.isEmpty() || cardName != cleanName(cardName) || key == b64(pubDer)) return null
        if (kem.size != MeshCrypto.KEM_PUB_LEN || kem1024.size != MeshCrypto.KEM_1024_PUB_LEN) return null
        if (!MeshCrypto.verifyPubV2(cardName, der, kem, kem1024, ub(p[5]))) return null

        val c = contacts[key] ?: Contact(key, cardName, kem, kem1024, ByteArray(0), false, false)
        c.name = cardName
        c.kem = kem
        c.kem1024 = kem1024
        for (f in frames) {
            if (f[0] == "PUB3" && f.size == 6 && f[1] == cardName && f[2] == key && c.pq.isEmpty()) {
                val pq = ub(f[3])
                val input = MeshCrypto.pubPqSigInput(cardName, der, pq)
                if (pq.size == PqSign.PUB_LEN && MeshCrypto.verifyPubPq(der, input, ub(f[4])) &&
                    PqSign.verify(pq, input, ub(f[5]))
                ) c.pq = pq
            }
            if (f[0] == "CAP" && f.size == 4 && f[1] == key && f[2] == "gost" &&
                MeshCrypto.verifyPubPq(der, gostInput(der), ub(f[3]))
            ) c.gost = true
        }
        contacts[key] = c
        save()
        return c
    }

    fun setVerified(c: Contact, value: Boolean) {
        c.verified = value
        save()
    }

    // Long-term keys only: the message may be opened up to 40 hours later.
    fun lock(text: String, to: Contact): String {
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) { "Pesan terlalu panjang" }
        return TEXT_MSG + MeshCrypto.wrapVersioned(
            text, ub(to.key), to.kem, priv, pubDer, 768, useChaCha = true,
            pqPriv = if (to.pq.isNotEmpty()) pqPriv else null, useGost = to.gost
        )
    }

    // Returns null when the text is not for this computer, too old, or damaged.
    // Throws IllegalStateException when it was already opened.
    fun open(clip: String): Opened? {
        if (!clip.contains(TEXT_MSG)) return null
        val line = clip.substringAfter(TEXT_MSG).filterNot { it.isWhitespace() }
        if (line.length > MAX_LINE) return null
        val msg = MeshCrypto.open(
            line, priv, MeshCrypto.kemPrivFromBytes(kemPriv), pubDer,
            MeshCrypto.kem1024PrivFromBytes(kem1024Priv),
            pqKeyOf = { contacts[b64(it)]?.pq?.takeIf { k -> k.isNotEmpty() } },
            maxAgeMs = MeshCrypto.CARRY_MAX_AGE_MS
        ) ?: return null
        val memory = CarriedSeen(seen)
        val id = b64(MessageDigest.getInstance("SHA-256").digest(line.toByteArray(Charsets.UTF_8)))
        check(memory.add(id, System.currentTimeMillis() / 3_600_000L)) { "Pesan ini sudah pernah dibuka" }
        seen = memory.save()
        save()
        val key = b64(msg.senderDer)
        val c = contacts[key]
        return Opened(msg.text, c?.name ?: "Tidak dikenal (PIN ${pinOf(msg.senderDer)})", c?.verified == true)
    }

    private fun save() {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { o ->
            fun block(b: ByteArray) {
                o.writeInt(b.size)
                o.write(b)
            }
            o.writeUTF(name)
            listOf(privRaw, pubDer, kemPriv, kemPub, kem1024Priv, kem1024Pub, pqPriv, pqPub).forEach(::block)
            o.writeInt(contacts.size)
            for (c in contacts.values) {
                o.writeUTF(c.key)
                o.writeUTF(c.name)
                block(c.kem)
                block(c.kem1024)
                block(c.pq)
                o.writeBoolean(c.gost)
                o.writeBoolean(c.verified)
            }
            o.writeInt(seen.size)
            seen.forEach(o::writeUTF)
        }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val sealed = salt + iv + cipher(Cipher.ENCRYPT_MODE, salt, iv).doFinal(bytes.toByteArray())
        // Written beside the old file first, so pulling the disk out does not destroy it.
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(sealed)
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    private fun load() {
        val raw = file.readBytes()
        val salt = raw.copyOfRange(0, 16)
        val iv = raw.copyOfRange(16, 28)
        val plain = cipher(Cipher.DECRYPT_MODE, salt, iv).doFinal(raw.copyOfRange(28, raw.size))
        DataInputStream(ByteArrayInputStream(plain)).use { i ->
            fun block() = ByteArray(i.readInt()).also { i.readFully(it) }
            name = i.readUTF()
            privRaw = block()
            pubDer = block()
            kemPriv = block()
            kemPub = block()
            kem1024Priv = block()
            kem1024Pub = block()
            pqPriv = block()
            pqPub = block()
            repeat(i.readInt()) {
                val c = Contact(i.readUTF(), i.readUTF(), block(), block(), block(), i.readBoolean(), i.readBoolean())
                contacts[c.key] = c
            }
            seen = (0 until i.readInt()).map { i.readUTF() }.toSet()
        }
        priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(privRaw))
    }

    private fun cipher(mode: Int, salt: ByteArray, iv: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(MeshCrypto.deriveArgon2id(password, salt), "AES"), GCMParameterSpec(128, iv))
        }

    companion object {
        const val MIN_PASSWORD = 10
        private const val MAX_LINE = 16 * 1024

        fun cleanName(raw: String): String =
            raw.replace("|", " ").replace("\n", " ").replace("\r", " ")
                .replace("✓", "").replace(":", "").trim().take(32)

        private fun gostInput(der: ByteArray) = "meshchat-cap-gost-v1".toByteArray(Charsets.UTF_8) + der

        fun create(file: File, password: String, name: String): Vault {
            require(password.length >= MIN_PASSWORD) { "Kata sandi minimal $MIN_PASSWORD karakter" }
            val v = Vault(file, password.toByteArray(Charsets.UTF_8))
            v.name = cleanName(name).ifEmpty { "MeshChat PC" }
            val ec = MeshCrypto.newKeys()
            v.priv = ec.private
            v.privRaw = ec.private.encoded
            v.pubDer = ec.public.encoded
            val (k1, p1) = MeshCrypto.newKemKeys()
            v.kemPriv = k1.encoded
            v.kemPub = p1.encoded
            val (k2, p2) = MeshCrypto.newKemKeys(MLKEMParameters.ml_kem_1024)
            v.kem1024Priv = k2.encoded
            v.kem1024Pub = p2.encoded
            val (s, q) = PqSign.newKeys()
            v.pqPriv = s
            v.pqPub = q
            v.save()
            return v
        }

        // Throws when the password is wrong or the file is damaged.
        fun unlock(file: File, password: String): Vault =
            Vault(file, password.toByteArray(Charsets.UTF_8)).also { it.load() }
    }
}
