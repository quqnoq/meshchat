package com.example.meshchat

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyStore
import java.security.spec.PKCS8EncodedKeySpec
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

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

    // Each contact's PUB frame signature (base64), so it can be forwarded to other devices.
    private val pubSigs = LinkedHashMap<String, String>()
    val verified = LinkedHashSet<String>()
    private val pubTimes = LinkedHashMap<String, Long>()
    private val relayStore = LinkedHashMap<String, RelayEntry>()

    private class RelayEntry(val line: String, val expiresAt: Long)

    // Limits concurrent incoming Bluetooth connections.
    private val connSlots = java.util.concurrent.Semaphore(MAX_CONNS)

    // Replay protection. Saved to preferences so it survives a restart.
    private val seenGroup = ReplayCache(SEEN_MAX, SEEN_TTL_MS)
    private val seenDirect = ReplayCache(SEEN_MAX, SEEN_TTL_MS)

    private fun firstSeen(cache: ReplayCache, prefKey: String, id: String): Boolean {
        synchronized(cache) {
            if (!cache.firstSeen(id)) return false
            prefs.edit().putStringSet(prefKey, cache.export()).apply()
            return true
        }
    }

    // Cache the group key so the expensive PBKDF2 is not repeated for every message.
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

    // True only when the user explicitly chose a room without encryption.
    @Volatile
    var groupPlain: Boolean = false

    @Volatile
    var themeIdx: Int = 0

    // Accent color index (ACCENTS). -1 = theme default.
    @Volatile
    var accentIdx: Int = -1

    // Index into TEXT_SIZES.
    @Volatile
    var textSizeIdx: Int = DEFAULT_TEXT_SIZE

    @Volatile
    var roundBubbles: Boolean = false

    @Volatile
    var showTime: Boolean = true

    @Volatile
    var lang: Lang = Lang.ID

    @Volatile
    var appLock: Boolean = false

    // One running mesh. stopMesh() ends it; startMesh() creates a new one.
    private class MeshSession {
        @Volatile
        var active = true
        var server: BluetoothServerSocket? = null
        var thread: Thread? = null
    }

    private var session: MeshSession? = null

    init {
        themeIdx = prefs.getInt("theme_idx", 0).coerceIn(0, THEMES.size - 1)
        accentIdx = prefs.getInt("accent_idx", -1)
        textSizeIdx = prefs.getInt("text_size_idx", DEFAULT_TEXT_SIZE).coerceIn(0, TEXT_SIZES.size - 1)
        roundBubbles = prefs.getBoolean("round_bubbles", false)
        showTime = prefs.getBoolean("show_time", true)
        lang = runCatching { Lang.valueOf(prefs.getString("lang", Lang.ID.name) ?: Lang.ID.name) }
            .getOrDefault(Lang.ID)
        appLock = prefs.getBoolean("app_lock", false)
        groupMode = prefs.getBoolean("group_mode", false)
        groupName = cleanName(prefs.getString("group_name", "mesh-room") ?: "mesh-room").ifEmpty { "mesh-room" }
        groupPlain = prefs.getBoolean("group_plain", false)
        seenGroup.restore(prefs.getStringSet("seen_group", emptySet()).orEmpty())
        seenDirect.restore(prefs.getStringSet("seen_direct", emptySet()).orEmpty())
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
            prefs.getStringSet("saved_pub_ts", emptySet())?.forEach { entry ->
                val idx = entry.indexOf("::")
                val ts = if (idx > 0) entry.substring(idx + 2).toLongOrNull() else null
                if (ts != null) pubTimes[entry.substring(0, idx)] = ts
            }
        }
    }

    private fun existingWrapperKey(): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return (ks.getEntry(WRAP_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun getOrCreateWrapperKey(): SecretKey {
        existingWrapperKey()?.let { return it }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            WRAP_ALIAS,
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
            val wrapper = existingWrapperKey() ?: return null
            cipher.init(Cipher.DECRYPT_MODE, wrapper, GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    // A new key is generated only when none was ever saved. If a saved key cannot
    // be opened, this fails instead of silently replacing the identity; the next
    // access tries again.
    private fun loadOrCreateKey(
        sealedName: String,
        pubName: String,
        generate: () -> Pair<ByteArray, ByteArray>
    ): Pair<ByteArray, ByteArray> {
        if (prefs.contains(sealedName) || prefs.contains(pubName)) {
            val priv = prefs.getString(sealedName, null)?.let { unsealPrivKey(it) }
            val pub = prefs.getString(pubName, null)?.let { ub(it) }
            check(priv != null && pub != null && pub.isNotEmpty()) { "Cannot open saved key: $sealedName" }
            return Pair(priv, pub)
        }
        val (priv, pub) = generate()
        val saved = prefs.edit()
            .putString(sealedName, sealPrivKey(priv))
            .putString(pubName, b64(pub))
            .commit()
        check(saved) { "Cannot save key: $sealedName" }
        return Pair(priv, pub)
    }

    private fun loadOrCreateIdentity(): IdentityBundle {
        // EC key (identity and signatures)
        val (ecPriv, ecPub) = loadOrCreateKey("sealed_priv", "pub_der") {
            val kp = MeshCrypto.newKeys()
            Pair(kp.private.encoded, kp.public.encoded)
        }
        // ML-KEM-768 key (post-quantum key exchange)
        val (kemPriv, kemPub) = loadOrCreateKey("sealed_kem_priv", "kem_pub") {
            val (kPriv, kPub) = MeshCrypto.newKemKeys()
            Pair(kPriv.encoded, kPub.encoded)
        }
        check(kemPub.size == MeshCrypto.KEM_PUB_LEN) { "Saved ML-KEM key is damaged" }
        return IdentityBundle(
            priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(ecPriv)),
            pubDer = ecPub,
            bundle = sha256(ecPub),
            kemPriv = MeshCrypto.kemPrivFromBytes(kemPriv),
            kemPub = kemPub
        )
    }

    fun identityOrNull(): IdentityBundle? = try {
        ident
    } catch (_: Exception) {
        say(I18n.identityError(lang), YEL)
        null
    }

    fun say(text: String, tag: Int = GREEN) {
        val item = ChatItem(kind = 0, who = "", text = text, tag = tag)
        pushItem(item)
    }

    fun pushItem(item: ChatItem) {
        // System notices are only shown in the status line and are not kept.
        if (item.kind != 0) {
            synchronized(items) {
                items.add(item)
                while (items.size > 400) {
                    items.removeAt(0)
                }
            }
        }
        ui?.onItem(item)
    }

    fun clearUnread() {
    }

    // Names are self-asserted by the sender, so unverified contacts also show their
    // key fingerprint. Only a verified contact (✓) can be trusted by name.
    fun label(key: String): String {
        val name = synchronized(contacts) { contacts[key] }?.let { displayName(it) }?.ifEmpty { null }
        val ok = synchronized(verified) { key in verified }
        return when {
            ok -> "${name ?: fpShort(key)} ✓"
            name == null -> fpShort(key)
            else -> "$name [${fpShort(key)}]"
        }
    }

    fun groupReady(): Boolean = groupPass.isNotEmpty() || groupPlain

    fun updateGroupMode(enabled: Boolean) {
        groupMode = enabled
        prefs.edit().putBoolean("group_mode", enabled).apply()
    }

    fun setGroup(name: String, pass: String, plain: Boolean): Boolean {
        val clean = cleanName(name).ifEmpty { "mesh-room" }
        if (!plain && pass.length < MIN_GROUP_PASS) {
            say("[!] Passphrase must be at least $MIN_GROUP_PASS characters", YEL)
            return false
        }
        groupName = clean
        groupPass = if (plain) "" else pass
        groupPlain = plain
        groupKeyCache = null
        prefs.edit().putString("group_name", clean).putBoolean("group_plain", plain).apply()
        say("[ok] Group: $clean", GREEN)
        if (plain) {
            say("[!] No passphrase: group messages are NOT encrypted", YEL)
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

    fun setChatStyle(sizeIdx: Int = textSizeIdx, round: Boolean = roundBubbles, time: Boolean = showTime) {
        textSizeIdx = sizeIdx.coerceIn(0, TEXT_SIZES.size - 1)
        roundBubbles = round
        showTime = time
        prefs.edit()
            .putInt("text_size_idx", textSizeIdx)
            .putBoolean("round_bubbles", round)
            .putBoolean("show_time", time)
            .apply()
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
    // An announcement that is not newer than the stored one is ignored.
    fun learnContact(key: String, rawName: String, kemKey: String, ts: Long, sigB64: String) {
        val me = identityOrNull() ?: return
        if (!isCanonicalB64(key) || !isCanonicalB64(kemKey) || !isCanonicalB64(sigB64)) return
        if (key == b64(me.pubDer)) return

        // The name must already be clean, exactly as the sender signed it.
        if (rawName.isEmpty() || rawName != cleanName(rawName)) return
        if (ts > System.currentTimeMillis() + MeshCrypto.MAX_FUTURE_MS) return

        val kemBytes = ub(kemKey)
        if (kemBytes.size != MeshCrypto.KEM_PUB_LEN) return
        val ecDer = ub(key)
        val sig = ub(sigB64)
        if (ecDer.isEmpty() || ecDer.size > 200) return
        if (sig.isEmpty() || sig.size > 100) return
        val known = synchronized(contacts) { pubTimes[key] }
        if (known != null && ts <= known) return
        if (!MeshCrypto.verifyPub(rawName, ecDer, kemBytes, ts, sig)) return

        val changed = synchronized(contacts) {
            val latest = pubTimes[key]
            if (latest != null && ts <= latest) return
            // Bounded contact list: when full, evict the oldest unverified contact.
            // Verified contacts are never evicted; if none can be evicted, drop the new one.
            if (!contacts.containsKey(key) && contacts.size >= MAX_CONTACTS) {
                val victim = contacts.keys.firstOrNull { k -> synchronized(verified) { k !in verified } }
                    ?: return
                contacts.remove(victim)
                kemKeys.remove(victim)
                pubSigs.remove(victim)
                pubTimes.remove(victim)
            }
            val differs = contacts[key] != rawName || kemKeys[key] != kemKey
            contacts[key] = rawName
            kemKeys[key] = kemKey
            pubSigs[key] = sigB64
            pubTimes[key] = ts
            prefs.edit()
                .putStringSet("saved_contacts", contacts.map { "${it.key}::${it.value}" }.toSet())
                .putStringSet("saved_kem", kemKeys.map { "${it.key}::${it.value}" }.toSet())
                .putStringSet("saved_sig", pubSigs.map { "${it.key}::${it.value}" }.toSet())
                .putStringSet("saved_pub_ts", pubTimes.map { "${it.key}::${it.value}" }.toSet())
                .apply()
            differs
        }
        if (changed) {
            ui?.onContacts()
            say("[+] Contact: ${displayName(rawName)}", GREEN)
        }
    }

    // onDone(true) only when the message was queued, so the UI keeps the text otherwise.
    fun send(text: String, targetKey: String?, onDone: (Boolean) -> Unit) {
        Thread {
            var queued = false
            try {
                queued = queueMessage(text, targetKey)
            } catch (e: Exception) {
                say("[!] Send failed: ${e.message}", YEL)
            } finally {
                onDone(queued)
            }
        }.start()
    }

    private fun queueMessage(text: String, targetKey: String?): Boolean {
        val payload = text.toByteArray(Charsets.UTF_8)
        if (payload.size > MAX_BYTES) {
            say("[!] Message exceeds the $MAX_BYTES byte limit", YEL)
            return false
        }
        val me = identityOrNull() ?: return false

        if (groupMode) {
            val room = groupName
            val pass = groupPass
            if (pass.isEmpty() && !groupPlain) {
                say("[!] ${I18n.needPass(lang)}", YEL)
                return false
            }
            val body = if (pass.isNotEmpty()) {
                "E:" + MeshCrypto.groupSeal(groupKeyFor(room, pass), room, text)
            } else {
                "P:" + b64(payload)
            }
            val ts = System.currentTimeMillis()
            val sig = MeshCrypto.signGroup(me.priv, me.pubDer, room, body, ts)
            val frame = "GRP|${b64(me.pubDer)}|$room|$ts|$body|${b64(sig)}"
            val id = groupId(me.pubDer, room, ts, body)
            putRelay(id, frame)
            firstSeen(seenGroup, "seen_group", id)
            val who = if (pass.isNotEmpty()) "$room 🔒" else room
            pushItem(ChatItem(kind = 2, who = who, text = text, tag = GREEN))
            return true
        }

        if (targetKey == null) {
            say(I18n.needInput(lang), YEL)
            return false
        }
        val recipDer = ub(targetKey)
        if (recipDer.isEmpty()) {
            say("[!] Invalid recipient key", YEL)
            return false
        }
        val recipKem = synchronized(contacts) { kemKeys[targetKey] }?.let { ub(it) }
        if (recipKem == null || recipKem.size != MeshCrypto.KEM_PUB_LEN) {
            say("[!] Contact has not sent an ML-KEM key yet (both phones must run the latest version)", YEL)
            return false
        }
        val wrapped = MeshCrypto.wrap(text, recipDer, recipKem, me.priv, me.pubDer, ttl = 6)
        putRelay(relayKey(wrapped) ?: return false, wrapped)
        pushItem(ChatItem(kind = 2, who = label(targetKey), text = text, tag = GREEN))
        return true
    }

    // Dedupe key for direct packets: everything except the TTL. A forged packet that
    // reuses a real packet's ID therefore cannot block the real one.
    private fun relayKey(line: String): String? {
        val p = line.split("|")
        if (p.size != 6) return null
        val joined = "${p[0]}|${p[2]}|${p[3]}|${p[4]}|${p[5]}"
        return b64(sha256(joined.toByteArray(Charsets.UTF_8)))
    }

    // Identifies a group message by its signed content, not by how it was encoded.
    private fun groupId(sender: ByteArray, room: String, ts: Long, body: String): String =
        contentId(
            sender,
            room.toByteArray(Charsets.UTF_8),
            ts.toString().toByteArray(Charsets.UTF_8),
            body.toByteArray(Charsets.UTF_8)
        )

    // Adds a packet to the relay queue. False if it is already there.
    private fun putRelay(id: String, line: String): Boolean = synchronized(relayStore) {
        pruneRelay()
        if (relayStore.containsKey(id)) return@synchronized false
        relayStore[id] = RelayEntry(line, System.currentTimeMillis() + SEEN_TTL_MS)
        while (relayStore.size > 256) {
            relayStore.remove(relayStore.keys.first())
        }
        true
    }

    // Caller must hold the relayStore lock.
    private fun pruneRelay() {
        val now = System.currentTimeMillis()
        relayStore.values.removeAll { it.expiresAt <= now }
    }

    // GRP|ecKey|room|timestamp|body|signature
    private fun handleGroupLine(p: List<String>) {
        val senderKey = p[1]
        val room = p[2]
        val ts = p[3].toLongOrNull() ?: return
        val body = p[4]

        val myRoom = groupName
        val pass = groupPass
        if (room != myRoom) return
        if (!isCanonicalB64(senderKey) || !isCanonicalB64(p[5]) || p[3] != ts.toString()) return

        // The sender must prove possession of the EC key they claim.
        val senderDer = ub(senderKey)
        if (senderDer.size > 200) return
        val gsig = ub(p[5])
        if (gsig.size > 100) return
        // Cheap freshness check first; the timestamp is also covered by the signature.
        if (!MeshCrypto.timestampFresh(ts)) return
        if (!MeshCrypto.verifyGroup(senderDer, room, body, ts, gsig)) return

        val msgText: String
        if (body.startsWith("E:")) {
            if (pass.isEmpty()) return
            val key = groupKeyFor(myRoom, pass)
            msgText = MeshCrypto.groupOpen(key, room, body.substring(2)) ?: return
        } else if (body.startsWith("P:")) {
            if (pass.isNotEmpty() || !groupPlain) return
            val bytes = ub(body.substring(2))
            if (bytes.isEmpty() || bytes.size > MAX_BYTES) return
            msgText = String(bytes, Charsets.UTF_8)
        } else {
            return
        }

        if (msgText.isEmpty() || msgText.toByteArray(Charsets.UTF_8).size > MAX_BYTES) return
        if (!firstSeen(seenGroup, "seen_group", groupId(senderDer, room, ts, body))) return

        lastMsg = msgText
        val isVer = synchronized(verified) { senderKey in verified }
        pushItem(
            ChatItem(
                kind = 1,
                who = "$room • ${label(senderKey)}",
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
                // PUB|name|ecKey|mlKemKey|timestamp|signature
                if (p.size != 6) return
                val ts = p[4].toLongOrNull() ?: return
                learnContact(p[2], p[1], p[3], ts, p[5])
            }
            "GRP" -> {
                // GRP|ecKey|room|timestamp|body|signature
                if (p.size == 6 && groupMode) {
                    handleGroupLine(p)
                }
            }
            else -> {
                // id|ttl|ephPub|kemCt|iv|ct
                if (p.size != 6) return
                val ttl = p[1].toIntOrNull() ?: return
                if (ttl < 0 || ttl > 16 || p[1] != ttl.toString()) return
                if (!listOf(p[0], p[2], p[3], p[4], p[5]).all { isCanonicalB64(it) }) return
                val me = identityOrNull() ?: return
                val rk = relayKey(line) ?: return
                if (!putRelay(rk, line)) return

                val opened = MeshCrypto.open(line, me.priv, me.kemPriv, me.pubDer) ?: return
                // This packet is for us: do not forward it again (TTL 0).
                synchronized(relayStore) {
                    relayStore[rk] = RelayEntry(
                        listOf(p[0], "0", p[2], p[3], p[4], p[5]).joinToString("|"),
                        System.currentTimeMillis() + SEEN_TTL_MS
                    )
                }
                val id = contentId(
                    opened.senderDer,
                    ub(p[0]),
                    opened.ts.toString().toByteArray(Charsets.UTF_8),
                    opened.text.toByteArray(Charsets.UTF_8)
                )
                if (!firstSeen(seenDirect, "seen_direct", id)) return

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

    fun startMesh() {
        val adapter = bt ?: return
        synchronized(lockObj) {
            if (session?.active == true) return
            val s = MeshSession()
            session = s
            s.thread = Thread { runMesh(adapter, s) }.also { it.start() }
        }
    }

    fun stopMesh() {
        val s = synchronized(lockObj) { session.also { session = null } } ?: return
        s.active = false
        closeServer(s)
        s.thread?.interrupt()
    }

    // Keeps the server open while Bluetooth is on and connects to paired devices.
    @SuppressLint("MissingPermission")
    private fun runMesh(adapter: BluetoothAdapter, s: MeshSession) {
        var warned = false
        while (s.active) {
            val ready = try {
                adapter.isEnabled && ensureServer(adapter, s)
            } catch (_: Exception) {
                false
            }
            if (ready) {
                warned = false
                connectBonded(adapter, s)
            } else {
                closeServer(s)
                if (!warned) say("[!] Bluetooth is off or unavailable", YEL)
                warned = true
            }
            try {
                Thread.sleep(8000L)
            } catch (_: InterruptedException) {
                break
            }
        }
        closeServer(s)
    }

    @SuppressLint("MissingPermission")
    private fun ensureServer(adapter: BluetoothAdapter, s: MeshSession): Boolean {
        synchronized(s) {
            if (s.server != null) return true
            if (!s.active) return false
            val server = adapter.listenUsingInsecureRfcommWithServiceRecord("meshchat", APP_UUID)
            s.server = server
            Thread { acceptLoop(s, server) }.start()
        }
        say("[..] Mesh RFCOMM active", DIM)
        return true
    }

    private fun closeServer(s: MeshSession, only: BluetoothServerSocket? = null) {
        synchronized(s) {
            val server = s.server ?: return
            if (only != null && only !== server) return
            s.server = null
            try { server.close() } catch (_: Exception) {}
        }
    }

    private fun acceptLoop(s: MeshSession, server: BluetoothServerSocket) {
        while (s.active) {
            // A failed accept means the server socket is dead; runMesh opens a new one.
            val sock = try {
                server.accept()
            } catch (_: Exception) {
                break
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
        closeServer(s, server)
    }

    @SuppressLint("MissingPermission")
    private fun connectBonded(adapter: BluetoothAdapter, s: MeshSession) {
        val bonded = try {
            adapter.bondedDevices?.toList().orEmpty()
        } catch (_: Exception) {
            emptyList()
        }
        for (dev in bonded) {
            if (!s.active) break
            var sock: BluetoothSocket? = null
            try {
                adapter.cancelDiscovery()
                sock = dev.createInsecureRfcommSocketToServiceRecord(APP_UUID)
                sock.connect()
                exchange(sock, isClient = true)
            } catch (_: Exception) {
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
    }

    // The timestamp of our own PUB frame changes only when its content changes.
    private fun ownPubTime(content: String): Long = synchronized(lockObj) {
        val now = System.currentTimeMillis()
        val old = prefs.getLong("own_pub_ts", 0L)
        val usable = old > 0L && old <= now + MeshCrypto.MAX_FUTURE_MS
        if (usable && prefs.getString("own_pub", null) == content) return@synchronized old
        val next = if (usable) maxOf(now, old + 1) else now
        prefs.edit().putString("own_pub", content).putLong("own_pub_ts", next).apply()
        next
    }

    // Reads one line with a hard length limit (BufferedReader.readLine has none).
    private fun readBoundedLine(r: java.io.BufferedReader, max: Int): String? {
        val sb = StringBuilder()
        while (true) {
            val c = r.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) return sb.toString()
            if (c != '\r'.code) sb.append(c.toChar())
            if (sb.length > max) throw java.io.IOException("line too long")
        }
    }

    private fun exchange(socket: BluetoothSocket, isClient: Boolean) {
        // Bluetooth sockets have no read timeout, so a watchdog closes the socket when
        // the exchange takes too long (stalled or slow-drip peer).
        val watchdog = Thread {
            try {
                Thread.sleep(EXCHANGE_TIMEOUT_MS)
                try { socket.close() } catch (_: Exception) {}
            } catch (_: InterruptedException) {
            }
        }
        watchdog.isDaemon = true
        watchdog.start()
        try {
            exchangeInner(socket, isClient)
        } finally {
            watchdog.interrupt()
        }
    }

    private fun exchangeInner(socket: BluetoothSocket, isClient: Boolean) {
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
                val me = identityOrNull()
                if (me != null) {
                    val myKem = b64(me.kemPub)
                    val myTs = ownPubTime("$myName|$myKem")
                    val mySig = MeshCrypto.signPub(me.priv, myName, me.pubDer, me.kemPub, myTs)
                    writer.write("PUB|$myName|${b64(me.pubDer)}|$myKem|$myTs|${b64(mySig)}\n")
                }

                // Forward the contacts we know, with their original signatures.
                val contactSnap = synchronized(contacts) {
                    contacts.entries.mapNotNull { e ->
                        val kem = kemKeys[e.key]
                        val sg = pubSigs[e.key]
                        val ts = pubTimes[e.key]
                        if (kem != null && sg != null && ts != null) {
                            "PUB|${e.value}|${e.key}|$kem|$ts|$sg"
                        } else {
                            null
                        }
                    }
                }
                for (frame in contactSnap) {
                    writer.write("$frame\n")
                }

                val relaySnap = synchronized(relayStore) {
                    pruneRelay()
                    relayStore.values.map { it.line }
                }
                for (rawLine in relaySnap) {
                    val parts = rawLine.split("|")
                    if (parts[0] == "GRP") {
                        // Do not forward group frames that are already outside the time window.
                        val gts = parts.getOrNull(3)?.toLongOrNull()
                        if (parts.size == 6 && gts != null && MeshCrypto.timestampFresh(gts)) {
                            writer.write("$rawLine\n")
                        }
                    } else if (parts.size == 6) {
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
                    }
                }
                writer.write("END\n")
                writer.flush()
            }

            fun pullFrames() {
                var frames = 0
                while (frames < MAX_FRAMES) {
                    val line = readBoundedLine(reader, MAX_LINE_CHARS) ?: break
                    if (line == "END") break
                    frames++
                    // One malformed line must not abort the whole exchange.
                    try {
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
    }

    companion object {
        // Safety limits (see the comments where they are used).
        private const val MAX_CONTACTS = 500
        private const val MAX_CONNS = 3
        private const val EXCHANGE_TIMEOUT_MS = 60_000L
        private const val MAX_LINE_CHARS = 16 * 1024
        private const val MAX_FRAMES = 1000
        private const val SEEN_MAX = 4096
        private const val SEEN_TTL_MS = MeshCrypto.MAX_AGE_MS + MeshCrypto.MAX_FUTURE_MS
        private const val WRAP_ALIAS = "meshchat_id_wrap_v1"

        @Volatile
        private var instance: Core? = null

        fun get(context: Context): Core =
            instance ?: synchronized(this) {
                instance ?: Core(context.applicationContext).also { instance = it }
            }
    }
}
