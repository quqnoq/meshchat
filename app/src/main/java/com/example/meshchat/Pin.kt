package com.example.meshchat

import java.security.MessageDigest

// PIN 12 karakter (60 bit) dari SHA-256 kunci publik EC.
private const val PIN_ABC = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

fun pinOf(pubDer: ByteArray): String {
    val h = MessageDigest.getInstance("SHA-256").digest(pubDer)
    var bits = 0L
    for (i in 0 until 8) bits = (bits shl 8) or (h[i].toLong() and 0xFF)
    return (0 until 12)
        .map { PIN_ABC[((bits ushr (59 - 5 * it)) and 31).toInt()] }
        .joinToString("")
        .chunked(4)
        .joinToString("-")
}

private fun cleanPin(s: String): String =
    s.uppercase()
        .replace('O', '0').replace('I', '1').replace('L', '1')
        .filter { it.isLetterOrDigit() }

// Perintah chat: "/pin" dan "/add XXXX-XXXX-XXXX".
// true = teks adalah perintah, jadi jangan dikirim sebagai pesan.
fun Core.handlePinCommand(text: String): Boolean {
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
                say("[!] PIN belum ketemu. Dekatkan HP, tunggu, lalu coba lagi", YEL)
            } else {
                setVerified(key, true)
                say("[ok] Terverifikasi: ${label(key)}", GREEN)
            }
        }
        else -> return false
    }
    return true
}
