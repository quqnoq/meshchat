package com.example.meshchat

import android.util.Base64
import java.util.UUID

val APP_UUID: UUID = UUID.fromString("7d1c4a5e-8b2f-4e61-9a3d-5c0f2b6e1a90")

const val SECURE_SCREEN = true
const val LOCK_AFTER_MS = 15_000L
const val REQ_UNLOCK = 2001
const val MIN_GROUP_PASS = 6
const val MAX_BYTES = 4000

const val BG = 0xFF0B0F0C.toInt()
const val GREEN = 0xFF5FE08A.toInt()
const val DIM = 0xFF8FB89C.toInt()
const val YEL = 0xFFFFD866.toInt()

data class ChatItem(
    val kind: Int, // 0 = info/system, 1 = incoming, 2 = outgoing
    val who: String,
    val text: String,
    val ts: Long = System.currentTimeMillis(),
    val tag: Int = GREEN,
    // Sealed direct messages. sealId is empty for ordinary messages.
    // Incoming: 1 = locked (text is the random-looking code), 2 = opened.
    // Outgoing: 1 = unlock code not sent yet, 2 = unlock code sent.
    val sealId: String = "",
    val sealState: Int = 0,
    // Outgoing sealed messages: the random-looking code the receiver sees.
    val code: String = "",
    // Outgoing message that is still being encrypted. It is shown at once and settles
    // into a normal sent message (or disappears if encryption fails).
    val pending: Boolean = false,
    // Outgoing direct message: wire packet id, recipient key, and whether the recipient's
    // phone confirmed it (a second check mark).
    val pktId: String = "",
    val peer: String = "",
    val acked: Boolean = false,
    // Belongs to the group room, so it can be cleared when the group is deleted.
    val group: Boolean = false
)

interface UiHook {
    fun onItem(item: ChatItem)
    fun onContacts()
    // An existing chat item changed (a sealed message was opened or its state moved).
    fun onItemsChanged() {}
}

data class Theme(
    val name: String,
    val bgc: Int,
    val hd: Int,
    val hdt: Int,
    val sub: Int,
    val bar: Int,
    val field: Int,
    val inT: Int,
    val tm: Int,
    val acc: Int,
    val accT: Int,
    val inB: Int,
    val outB: Int,
    val outT: Int,
    val warn: Int,
    val light: Boolean
)

val THEMES = listOf(
    Theme(
        name = "Matrix Dark",
        bgc = 0xFF0B0F0C.toInt(),
        hd = 0xFF101813.toInt(),
        hdt = 0xFFE6F5EA.toInt(),
        sub = 0xFF8FB89C.toInt(),
        bar = 0xFF101813.toInt(),
        field = 0xFF19261E.toInt(),
        inT = 0xFFE6F5EA.toInt(),
        tm = 0xFF7FA38B.toInt(),
        acc = 0xFF5FE08A.toInt(),
        accT = 0xFF07110A.toInt(),
        inB = 0xFF17241C.toInt(),
        outB = 0xFF234730.toInt(),
        outT = 0xFFF0FFF5.toInt(),
        warn = 0xFFFFD866.toInt(),
        light = false
    ),
    Theme(
        name = "Slate Light",
        bgc = 0xFFF3F6F4.toInt(),
        hd = 0xFFFFFFFF.toInt(),
        hdt = 0xFF121A15.toInt(),
        sub = 0xFF54685B.toInt(),
        bar = 0xFFFFFFFF.toInt(),
        field = 0xFFE6ECE8.toInt(),
        inT = 0xFF121A15.toInt(),
        tm = 0xFF6A7E71.toInt(),
        acc = 0xFF1E8E4E.toInt(),
        accT = 0xFFFFFFFF.toInt(),
        inB = 0xFFE6ECE8.toInt(),
        outB = 0xFFC7EBD4.toInt(),
        outT = 0xFF0E2417.toInt(),
        warn = 0xFFB26A00.toInt(),
        light = true
    ),
    Theme(
        name = "Mesh Dark",
        bgc = 0xFF0C1110.toInt(),
        hd = 0xFF121A18.toInt(),
        hdt = 0xFFEAF4F0.toInt(),
        sub = 0xFF7FA396.toInt(),
        bar = 0xFF121A18.toInt(),
        field = 0xFF1A2522.toInt(),
        inT = 0xFFEAF4F0.toInt(),
        tm = 0xFF6F8F83.toInt(),
        acc = 0xFF4FD1A5.toInt(),
        accT = 0xFF07120E.toInt(),
        inB = 0xFF16201D.toInt(),
        outB = 0xFF1F4A3B.toInt(),
        outT = 0xFFF2FBF7.toInt(),
        warn = 0xFFFFD866.toInt(),
        light = false
    )
)

val ACCENTS = listOf(
    "Hijau" to 0xFF4FD1A5.toInt(),
    "Biru" to 0xFF6AA7FF.toInt(),
    "Ungu" to 0xFFB794F6.toInt(),
    "Oranye" to 0xFFFFA45C.toInt(),
    "Pink" to 0xFFF472B6.toInt(),
    "Merah" to 0xFFFF6B6B.toInt()
)

fun mixColor(a: Int, b: Int, t: Float): Int {
    fun ch(s: Int) = (((a shr s) and 0xFF) * (1f - t) + ((b shr s) and 0xFF) * t).toInt()
    return (0xFF shl 24) or (ch(16) shl 16) or (ch(8) shl 8) or ch(0)
}

fun Theme.withAccent(c: Int): Theme = copy(
    acc = c,
    accT = if (light) 0xFFFFFFFF.toInt() else 0xFF07120E.toInt(),
    outB = mixColor(inB, c, if (light) 0.40f else 0.35f)
)

enum class Lang(val label: String) {
    EN("EN"),
    ID("ID"),
    RU("RU"),
    DE("DE")
}

object I18n {
    fun header(l: Lang): String = when (l) {
        Lang.ID -> "Offline Bluetooth Mesh • Terenkripsi"
        Lang.RU -> "Офлайн Bluetooth Mesh • Зашифровано"
        Lang.DE -> "Offline Bluetooth Mesh • Verschlüsselt"
        else -> "Offline Bluetooth Mesh • Encrypted"
    }

    fun groupSummary(l: Lang, name: String, hasPass: Boolean): String {
        val lockMark = if (hasPass) "🔒" else "🔓"
        return when (l) {
            Lang.ID -> "$lockMark Grup: $name"
            Lang.RU -> "$lockMark Группа: $name"
            Lang.DE -> "$lockMark Gruppe: $name"
            else -> "$lockMark Group: $name"
        }
    }

    fun msgHint(l: Lang): String = when (l) {
        Lang.ID -> "Pesan terenkripsi"
        Lang.RU -> "Зашифрованное сообщение"
        Lang.DE -> "Verschlüsselte Nachricht"
        else -> "Encrypted message"
    }

    fun meshStatus(l: Lang, n: Int): String = when (l) {
        Lang.ID -> "● Mesh aktif • $n kontak"
        Lang.RU -> "● Mesh активен • контактов: $n"
        Lang.DE -> "● Mesh aktiv • $n Kontakte"
        else -> "● Mesh active • $n contacts"
    }

    fun menuProfile(l: Lang): String = when (l) {
        Lang.ID -> "Foto & warna"
        Lang.RU -> "Фото и цвет"
        Lang.DE -> "Foto & Farbe"
        else -> "Photo & color"
    }

    fun menuJitter(l: Lang): String = when (l) {
        Lang.ID -> "Jeda acak penerusan"
        Lang.RU -> "Случайная задержка пересылки"
        Lang.DE -> "Zufällige Weiterleitungsverzögerung"
        else -> "Random forwarding delay"
    }

    fun off(l: Lang): String = when (l) {
        Lang.ID -> "Mati"
        Lang.RU -> "Выкл"
        Lang.DE -> "Aus"
        else -> "Off"
    }

    fun sendBtn(l: Lang): String = when (l) {
        Lang.ID -> "Kirim"
        Lang.RU -> "Отправить"
        Lang.DE -> "Senden"
        else -> "Send"
    }

    fun modeGroup(l: Lang): String = when (l) {
        Lang.ID -> "Mode Grup"
        Lang.RU -> "Режим группы"
        Lang.DE -> "Gruppenmodus"
        else -> "Group Mode"
    }

    fun modeContact(l: Lang): String = when (l) {
        Lang.ID -> "Mode Kontak"
        Lang.RU -> "Режим контакта"
        Lang.DE -> "Kontaktmodus"
        else -> "Contact Mode"
    }

    fun actionBtn(l: Lang, groupMode: Boolean): String =
        if (groupMode) "[ ${modeGroup(l)} ]" else when (l) {
            Lang.ID -> "[ Verifikasi Kunci ]"
            Lang.RU -> "[ Проверить ключ ]"
            Lang.DE -> "[ Schlüssel prüfen ]"
            else -> "[ Verify Key ]"
        }

    fun copyBtn(l: Lang): String = when (l) {
        Lang.ID -> "[ Salin Pesan Terakhir ]"
        Lang.RU -> "[ Копировать последнее ]"
        Lang.DE -> "[ Letzte Nachricht kopieren ]"
        else -> "[ Copy Last Message ]"
    }

    fun menuTheme(l: Lang): String = when (l) {
        Lang.ID -> "Tema"
        Lang.RU -> "Тема"
        Lang.DE -> "Design"
        else -> "Theme"
    }

    fun menuLanguage(l: Lang): String = when (l) {
        Lang.ID -> "Bahasa"
        Lang.RU -> "Язык"
        Lang.DE -> "Sprache"
        else -> "Language"
    }

    fun lockBtn(l: Lang, enabled: Boolean): String = when (l) {
        Lang.ID -> if (enabled) "[ Kunci Aplikasi: Aktif ]" else "[ Kunci Aplikasi: Nonaktif ]"
        Lang.RU -> if (enabled) "[ Блокировка: Вкл ]" else "[ Блокировка: Выкл ]"
        Lang.DE -> if (enabled) "[ App-Sperre: An ]" else "[ App-Sperre: Aus ]"
        else -> if (enabled) "[ App Lock: On ]" else "[ App Lock: Off ]"
    }

    fun lockDesc(l: Lang): String = when (l) {
        Lang.ID -> "Konfirmasi kunci layar untuk membuka MeshChat"
        Lang.RU -> "Подтвердите экран блокировки для входа в MeshChat"
        Lang.DE -> "Gerätesperre bestätigen, um MeshChat zu öffnen"
        else -> "Confirm device credential to unlock MeshChat"
    }

    fun lockNoScreenLock(l: Lang): String = when (l) {
        Lang.ID -> "[!] Kunci layar perangkat belum aktif"
        Lang.RU -> "[!] Блокировка экрана устройства не настроена"
        Lang.DE -> "[!] Keine Gerätesperre auf dem Gerät eingerichtet"
        else -> "[!] No secure screen lock set on device"
    }

    fun noBt(l: Lang): String = when (l) {
        Lang.ID -> "[!] Perangkat tidak mendukung Bluetooth"
        Lang.RU -> "[!] Bluetooth не поддерживается устройством"
        Lang.DE -> "[!] Bluetooth wird auf diesem Gerät nicht unterstützt"
        else -> "[!] Bluetooth is not available on this device"
    }

    fun permNeeded(l: Lang): String = when (l) {
        Lang.ID -> "[!] Izin Bluetooth / Notifikasi diperlukan"
        Lang.RU -> "[!] Требуются разрешения Bluetooth / уведомлений"
        Lang.DE -> "[!] Bluetooth- / Benachrichtigungsberechtigung erforderlich"
        else -> "[!] Bluetooth / notification permission required"
    }

    fun needInput(l: Lang): String = when (l) {
        Lang.ID -> "[!] Pilih target atau isi pesan terlebih dahulu"
        Lang.RU -> "[!] Выберите получателя или введите текст"
        Lang.DE -> "[!] Ziel auswählen oder Nachricht eingeben"
        else -> "[!] Select a target or enter a message first"
    }

    fun noMsg(l: Lang): String = when (l) {
        Lang.ID -> "[!] Belum ada pesan untuk disalin"
        Lang.RU -> "[!] Нет сообщений для копирования"
        Lang.DE -> "[!] Keine Nachricht zum Kopieren vorhanden"
        else -> "[!] No message available to copy"
    }

    fun copied(l: Lang): String = when (l) {
        Lang.ID -> "[ok] Disalin ke clipboard (auto-hapus 30 detik)"
        Lang.RU -> "[ok] Скопировано в буфер (очистка через 30 сек)"
        Lang.DE -> "[ok] In Zwischenablage kopiert (Löschung in 30s)"
        else -> "[ok] Copied to clipboard (auto-wipe in 30s)"
    }

    fun verifiedTag(l: Lang, ok: Boolean): String = when (l) {
        Lang.ID -> if (ok) "Terverifikasi" else "Belum terverifikasi"
        Lang.RU -> if (ok) "Проверено" else "Не проверено"
        Lang.DE -> if (ok) "Verifiziert" else "Nicht verifiziert"
        else -> if (ok) "Verified" else "Unverified"
    }
}

fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)

fun ub(s: String): ByteArray = try {
    Base64.decode(s, Base64.NO_WRAP)
} catch (_: Exception) {
    ByteArray(0)
}

fun fpFull(data: ByteArray): String {
    if (data.isEmpty()) return "-"
    val hex = data.joinToString("") { "%02x".format(it) }
    return hex.chunked(4).joinToString(" ")
}

// Fingerprint of an ML-DSA public key. The key itself is about 2 KB, so the SHA-256 of it is
// shown, in the same format as fpFull. "-" when there is no key.
fun fpPq(pq: ByteArray?): String {
    if (pq == null || pq.isEmpty()) return "-"
    return fpFull(java.security.MessageDigest.getInstance("SHA-256").digest(pq))
}

fun fpShort(key: String): String {
    val clean = key.trim()
    if (clean.length <= 10) return clean
    return "${clean.take(6)}…${clean.takeLast(4)}"
}
