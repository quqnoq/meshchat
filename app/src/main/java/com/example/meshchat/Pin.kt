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

fun cleanPin(s: String): String =
    s.uppercase()
        .replace('O', '0').replace('I', '1').replace('L', '1')
        .filter { it.isLetterOrDigit() }

// Fingerprint of an EC public key, computed the same way for my key and a contact's key.
fun fpEc(pubDer: ByteArray): String = fpFull(MessageDigest.getInstance("SHA-256").digest(pubDer))
