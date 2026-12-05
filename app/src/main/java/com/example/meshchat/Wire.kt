package com.example.meshchat

import org.bouncycastle.util.encoders.Base64
import java.security.MessageDigest

// Encoding, fingerprint and replay helpers. No Android dependency.

fun b64(b: ByteArray): String = Base64.toBase64String(b)

fun ub(s: String): ByteArray = try {
    Base64.decode(s)
} catch (_: Exception) {
    ByteArray(0)
}

// Base64 can spell the same bytes in more than one way. Only the exact form
// that b64() produces is accepted from the network.
fun isCanonicalB64(s: String): Boolean = s.isNotEmpty() && b64(ub(s)) == s

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

fun fpFull(data: ByteArray): String {
    if (data.isEmpty()) return "-"
    val hex = data.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    return hex.chunked(4).joinToString(" ")
}

// Full fingerprint of a base64 public key: SHA-256 of the key bytes.
fun fingerprint(key: String): String {
    val raw = ub(key.trim())
    return if (raw.isEmpty()) "-" else fpFull(sha256(raw))
}

// Short ID: the first 64 bits of the fingerprint.
fun fpShort(key: String): String = fingerprint(key).take(19)

fun cleanName(raw: String): String =
    raw.replace("|", " ")
        .replace("\n", " ")
        .replace("\r", " ")
        .trim()
        .take(32)

// Removes characters a sender could use to imitate the verified mark or the ID.
fun displayName(name: String): String =
    name.filterNot { it in "[]\u2713\u2714\u2705\u2611" }.trim()

// Hash of several fields; each is length-prefixed so boundaries cannot shift.
fun contentId(vararg fields: ByteArray): String {
    val md = MessageDigest.getInstance("SHA-256")
    for (f in fields) {
        md.update("${f.size}:".toByteArray(Charsets.UTF_8))
        md.update(f)
    }
    return b64(md.digest())
}

// Remembers message IDs until they are too old to be accepted anyway.
class ReplayCache(private val max: Int, private val ttlMs: Long) {
    private val entries = LinkedHashMap<String, Long>() // id -> expiry time

    @Synchronized
    fun firstSeen(id: String, now: Long = System.currentTimeMillis()): Boolean {
        entries.values.removeAll { it <= now }
        if (entries.containsKey(id)) return false
        entries[id] = now + ttlMs
        while (entries.size > max) entries.remove(entries.keys.first())
        return true
    }

    @Synchronized
    fun export(): Set<String> = entries.map { "${it.value}:${it.key}" }.toSet()

    @Synchronized
    fun restore(saved: Set<String>, now: Long = System.currentTimeMillis()) {
        saved.mapNotNull { s ->
            val expiry = s.substringBefore(':').toLongOrNull()
            val id = s.substringAfter(':', "")
            if (expiry == null || expiry <= now || id.isEmpty()) null else id to expiry
        }.sortedBy { it.second }.takeLast(max).forEach { entries[it.first] = it.second }
    }
}
