package com.example.meshchat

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
    val tag: Int = GREEN
)

interface UiHook {
    fun onItem(item: ChatItem)
    fun onContacts()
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

// Message text sizes in sp, with the label shown in the appearance screen.
val TEXT_SIZES = listOf("S" to 13f, "M" to 15f, "L" to 18f, "XL" to 21f)
const val DEFAULT_TEXT_SIZE = 1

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

    fun groupSummary(l: Lang, name: String, hasPass: Boolean, plain: Boolean): String {
        val mark = if (hasPass) "🔒" else if (plain) "🔓" else "⚠"
        val base = when (l) {
            Lang.ID -> "$mark Grup: $name"
            Lang.RU -> "$mark Группа: $name"
            Lang.DE -> "$mark Gruppe: $name"
            else -> "$mark Group: $name"
        }
        return if (hasPass || plain) base else "$base • ${needPass(l)}"
    }

    fun needPass(l: Lang): String = when (l) {
        Lang.ID -> "isi passphrase"
        Lang.RU -> "введите пароль"
        Lang.DE -> "Passphrase eingeben"
        else -> "enter passphrase"
    }

    fun noEncryption(l: Lang): String = when (l) {
        Lang.ID -> "Tanpa enkripsi (siapa pun bisa membaca)"
        Lang.RU -> "Без шифрования (прочитать может любой)"
        Lang.DE -> "Ohne Verschlüsselung (für alle lesbar)"
        else -> "No encryption (anyone can read)"
    }

    fun pickContact(l: Lang): String = when (l) {
        Lang.ID -> "— Pilih kontak —"
        Lang.RU -> "— Выберите контакт —"
        Lang.DE -> "— Kontakt wählen —"
        else -> "— Select a contact —"
    }

    fun identityError(l: Lang): String = when (l) {
        Lang.ID -> "[!] Kunci identitas tidak bisa dibuka. Coba mulai ulang HP."
        Lang.RU -> "[!] Не удалось открыть ключ. Перезагрузите телефон."
        Lang.DE -> "[!] Identitätsschlüssel nicht lesbar. Telefon neu starten."
        else -> "[!] Cannot open the identity key. Try restarting the phone."
    }

    fun myFingerprint(l: Lang): String = when (l) {
        Lang.ID -> "Fingerprint kamu"
        Lang.RU -> "Ваш отпечаток"
        Lang.DE -> "Dein Fingerabdruck"
        else -> "Your fingerprint"
    }

    fun contactFingerprint(l: Lang): String = when (l) {
        Lang.ID -> "Fingerprint kontak"
        Lang.RU -> "Отпечаток контакта"
        Lang.DE -> "Fingerabdruck des Kontakts"
        else -> "Contact fingerprint"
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

    fun menuAppearance(l: Lang): String = when (l) {
        Lang.ID -> "Tampilan chat"
        Lang.RU -> "Вид чата"
        Lang.DE -> "Chat-Ansicht"
        else -> "Chat appearance"
    }

    fun preview(l: Lang): String = when (l) {
        Lang.ID -> "Pratinjau"
        Lang.RU -> "Предпросмотр"
        Lang.DE -> "Vorschau"
        else -> "Preview"
    }

    fun textSize(l: Lang): String = when (l) {
        Lang.ID -> "Ukuran teks"
        Lang.RU -> "Размер текста"
        Lang.DE -> "Textgröße"
        else -> "Text size"
    }

    fun bubbleShape(l: Lang): String = when (l) {
        Lang.ID -> "Bentuk gelembung"
        Lang.RU -> "Форма сообщений"
        Lang.DE -> "Blasenform"
        else -> "Bubble shape"
    }

    fun shapeFlat(l: Lang): String = when (l) {
        Lang.ID -> "Kotak"
        Lang.RU -> "Прямые"
        Lang.DE -> "Eckig"
        else -> "Square"
    }

    fun shapeRound(l: Lang): String = when (l) {
        Lang.ID -> "Bulat"
        Lang.RU -> "Круглые"
        Lang.DE -> "Rund"
        else -> "Round"
    }

    fun timeLabel(l: Lang): String = when (l) {
        Lang.ID -> "Jam pesan"
        Lang.RU -> "Время сообщений"
        Lang.DE -> "Uhrzeit"
        else -> "Message time"
    }

    fun show(l: Lang): String = when (l) {
        Lang.ID -> "Tampilkan"
        Lang.RU -> "Показать"
        Lang.DE -> "Anzeigen"
        else -> "Show"
    }

    fun hide(l: Lang): String = when (l) {
        Lang.ID -> "Sembunyikan"
        Lang.RU -> "Скрыть"
        Lang.DE -> "Ausblenden"
        else -> "Hide"
    }

    fun accentColor(l: Lang): String = when (l) {
        Lang.ID -> "Warna"
        Lang.RU -> "Цвет"
        Lang.DE -> "Farbe"
        else -> "Color"
    }

    fun defaultChip(l: Lang): String = when (l) {
        Lang.ID -> "Bawaan"
        Lang.RU -> "Стандарт"
        Lang.DE -> "Standard"
        else -> "Default"
    }

    fun photo(l: Lang): String = when (l) {
        Lang.ID -> "Foto profil"
        Lang.RU -> "Фото профиля"
        Lang.DE -> "Profilfoto"
        else -> "Profile photo"
    }

    fun change(l: Lang): String = when (l) {
        Lang.ID -> "Ganti"
        Lang.RU -> "Изменить"
        Lang.DE -> "Ändern"
        else -> "Change"
    }

    fun remove(l: Lang): String = when (l) {
        Lang.ID -> "Hapus"
        Lang.RU -> "Удалить"
        Lang.DE -> "Entfernen"
        else -> "Remove"
    }

    fun reset(l: Lang): String = when (l) {
        Lang.ID -> "Atur ulang"
        Lang.RU -> "Сброс"
        Lang.DE -> "Zurücksetzen"
        else -> "Reset"
    }

    fun sampleIn(l: Lang): String = when (l) {
        Lang.ID -> "Halo, ini contoh pesan masuk."
        Lang.RU -> "Привет, это входящее сообщение."
        Lang.DE -> "Hallo, das ist eine eingehende Nachricht."
        else -> "Hi, this is an incoming message."
    }

    fun sampleOut(l: Lang): String = when (l) {
        Lang.ID -> "Dan ini contoh pesan yang kamu kirim."
        Lang.RU -> "А это ваше сообщение."
        Lang.DE -> "Und das ist deine Nachricht."
        else -> "And this is a message you sent."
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
