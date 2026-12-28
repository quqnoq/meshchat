package com.example.meshchat

import android.widget.Button
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.CaptureActivity
import android.bluetooth.BluetoothAdapter
import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.graphics.Outline
import android.graphics.Typeface
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.text.InputFilter
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView

@SuppressLint("MissingPermission")
class MainActivity : Activity(), UiHook {
    lateinit var core: Core

    lateinit var rootView: LinearLayout
    lateinit var headerBar: LinearLayout
    lateinit var avatarTv: TextView
    lateinit var logoIv: ImageView
    lateinit var titleTv: TextView
    lateinit var subTv: TextView
    lateinit var menuTv: TextView
    lateinit var statusTv: TextView
    lateinit var targetBar: FrameLayout
    lateinit var spin: Spinner
    lateinit var scroll: ScrollView
    lateinit var listScroll: ScrollView
    lateinit var listBox: LinearLayout
    lateinit var backTv: TextView
    var inList = true
    lateinit var chatBox: LinearLayout
    lateinit var inputBar: LinearLayout
    lateinit var msg: EditText
    lateinit var sendTv: TextView

    private var activeDialog: AlertDialog? = null
    private var pendingPinAction: (() -> Unit)? = null
    private var clearClipRunnable: Runnable? = null
    private var sendGuardRunnable: Runnable? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    var locked = false
    var authing = false
    var sending = false
    var serviceStarted = false
    var permAskedThisSession = false
    var leftAt = 0L

    private var avatarBmp: Bitmap? = null

    val timeFmt = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())

    companion object {
        private const val KEY_DRAFT_MSG = "draft_msg"
        private const val KEY_LOCKED = "locked"
        private const val KEY_LEFT_AT = "left_at"
        private const val KEY_PERM_ASKED = "perm_asked"
        private const val REQ_PERMS = 1
        private const val REQ_PIN_PERMS = 7301
        private const val REQ_SCAN = 7302
        private const val REQ_PHOTO = 2002
        private const val AVATAR_PX = 256
        private const val MAX_BUBBLES = 300
        private const val MAX_MSG_LEN = 2000
        private const val SEALED_PREVIEW_CHARS = 240
        private const val NEAR_BOTTOM_DP = 80
        private const val SEND_GUARD_MS = 4000L
        private const val CLIP_CLEAR_MS = 30_000L
    }

    private val restoreSub = Runnable {
        updateStatus()
        statusTv.setTextColor(theme().sub)
    }

    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        // Hide the default title bar (the "MeshChat" text at the very top)
        requestWindowFeature(Window.FEATURE_NO_TITLE)

        // FIX 1: shrink the layout when the keyboard opens so the chat and
        // the input box stay visible instead of being covered.
        @Suppress("DEPRECATION")
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)

        core = Core.get(applicationContext)
        core.ui = this

        ui()
        loadAvatar()
        restoreInstance(s)
        applyTexts()
        applyTheme()
        applyScreenSecurity(lockRequired())

        if (core.appLock && !deviceSecure()) {
            core.say(I18n.lockNoScreenLock(core.lang), YEL)
        }

        locked = lockRequired()
        if (locked) {
            engageLockUi()
        } else {
            core.uiVisible = true
            boot()
        }
    }

    private fun applyScreenSecurity(forceSecure: Boolean) {
        if (SECURE_SCREEN || forceSecure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun clearSensitiveInputs() {
        if (::msg.isInitialized && msg.text.isNotEmpty()) {
            msg.text.clear()
        }
    }

    private fun engageLockUi() {
        locked = true
        applyScreenSecurity(true)
        dismissDialog()
        clearSensitiveInputs()
        if (::chatBox.isInitialized && chatBox.childCount > 0) {
            chatBox.removeAllViews()
        }
        if (::rootView.isInitialized) {
            rootView.visibility = View.INVISIBLE
        }
        core.uiVisible = false
    }

    private fun restoreInstance(s: Bundle?) {
        if (s == null) return
        locked = s.getBoolean(KEY_LOCKED, false)
        leftAt = s.getLong(KEY_LEFT_AT, 0L)
        permAskedThisSession = s.getBoolean(KEY_PERM_ASKED, false)

        val draft = s.getString(KEY_DRAFT_MSG)
        if (!locked && !draft.isNullOrEmpty() && ::msg.isInitialized) {
            val safeDraft = draft.take(MAX_MSG_LEN)
            msg.setText(safeDraft)
            msg.setSelection(msg.text.length)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (::msg.isInitialized && !locked && core.uiVisible) {
            outState.putString(KEY_DRAFT_MSG, msg.text.toString().take(MAX_MSG_LEN))
        }
        outState.putBoolean(KEY_LOCKED, locked)
        outState.putLong(KEY_LEFT_AT, leftAt)
        outState.putBoolean(KEY_PERM_ASKED, permAskedThisSession)
    }

    fun deviceSecure(): Boolean {
        val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return km.isDeviceSecure
    }

    fun lockRequired(): Boolean = core.hasAppPassword() || (core.appLock && deviceSecure())

    fun boot() {
        core.ui = this
        if (locked) return
        if (core.bt == null) {
            core.say(I18n.noBt(core.lang), YEL)
            return
        }
        val miss = missingPerms()
        if (miss.isEmpty()) {
            startMeshService()
            return
        }
        if (!permAskedThisSession) {
            permAskedThisSession = true
            requestPermissions(miss.toTypedArray(), REQ_PERMS)
        } else {
            promptOpenSettingsIfNeeded(miss)
        }
    }

    private fun promptOpenSettingsIfNeeded(miss: List<String>) {
        if (isFinishing || isDestroyed || locked) return
        val permanentlyDenied = miss.any { perm ->
            Build.VERSION.SDK_INT >= 23 && !shouldShowRequestPermissionRationale(perm)
        }
        if (!permanentlyDenied) return

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle("MeshChat")
            .setMessage(I18n.permNeeded(core.lang))
            .setPositiveButton(core.tr("PENGATURAN", "SETTINGS")) { _, _ -> openAppSettings() }
            .setNegativeButton(core.tr("TUTUP", "CLOSE"), null)
            .show()
    }

    private fun openAppSettings() {
        try {
            val intent = Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", packageName, null)
            )
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(intent)
        } catch (_: Exception) {
            core.say(I18n.permNeeded(core.lang), YEL)
        }
    }

    fun unlockNow() {
        locked = false
        leftAt = SystemClock.elapsedRealtime()
        applyScreenSecurity(false)
        rootView.visibility = View.VISIBLE
        core.uiVisible = true
        rebuildChat()
        core.clearUnread()
        boot()
        openShared()
    }

    fun requestUnlock() {
        if (authing || isFinishing || isDestroyed) return
        if (!lockRequired()) {
            unlockNow()
            return
        }
        if (core.hasAppPassword()) {
            passwordUnlockDialog()
            return
        }
        val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val i = km.createConfirmDeviceCredentialIntent("MeshChat", I18n.lockDesc(core.lang))
        if (i == null) {
            unlockNow()
            return
        }
        authing = true
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(i, REQ_UNLOCK)
        } catch (_: Exception) {
            authing = false
            finish()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PHOTO) {
            if (resultCode == RESULT_OK) {
                data?.data?.let { saveAvatar(it) }
            }
            return
        }
        if (requestCode == REQ_SCAN) {
            if (resultCode == RESULT_OK) {
                addByQr(data?.getStringExtra("SCAN_RESULT").orEmpty())
            }
            return
        }
        if (requestCode != REQ_UNLOCK) return
        authing = false
        if (resultCode == RESULT_OK) {
            unlockNow()
        } else {
            engageLockUi()
            finish()
        }
    }

    override fun onResume() {
        super.onResume()
        core.ui = this
        if (authing) return

        val elapsed = SystemClock.elapsedRealtime() - leftAt
        if (!locked && lockRequired() && leftAt > 0L && elapsed > LOCK_AFTER_MS) {
            locked = true
        }

        if (locked) {
            engageLockUi()
            requestUnlock()
        } else {
            applyScreenSecurity(false)
            rootView.visibility = View.VISIBLE
            core.uiVisible = true
            if (::chatBox.isInitialized && chatBox.childCount == 0) {
                rebuildChat()
            }
            core.clearUnread()
            boot()
            openShared()
        }
    }

    private fun openShared() {
        if (locked) return
        val text = core.pendingShare ?: return
        core.pendingShare = null
        offeredClip = text.hashCode()
        // Any app can send a share, so nothing is opened without a tap.
        if (core.isCarriedText(text)) offerText(core.tr("Ada teks MeshChat yang dibagikan. Buka sekarang?", "MeshChat text was shared with you. Open it now?"), text)
    }

    private fun offerText(message: String, text: String) {
        activeDialog?.dismiss()
        activeDialog = AlertDialog.Builder(this)
            .setTitle("MeshChat")
            .setMessage(message)
            .setPositiveButton(core.tr("BUKA", "OPEN")) { _, _ -> Thread { core.importText(text) }.start() }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
            .show()
    }

    // Offers to open a MeshChat text that was copied in another app. The clipboard
    // can only be read while this app has focus.
    private var offeredClip = 0

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || locked || isFinishing || isDestroyed) return
        if (activeDialog?.isShowing == true) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        // "meshchat" is the label of text this app copied itself.
        if (cm.primaryClipDescription?.label == "meshchat") return
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() ?: return
        if (!core.isCarriedText(text) || text.hashCode() == offeredClip) return
        offeredClip = text.hashCode()
        offerText(core.tr("Ada teks MeshChat yang disalin. Buka sekarang?", "You copied MeshChat text. Open it now?"), text)
    }

    override fun onPause() {
        core.uiVisible = false
        if (!authing) {
            leftAt = SystemClock.elapsedRealtime()
            if (lockRequired() && LOCK_AFTER_MS <= 0L) {
                engageLockUi()
            }
        }
        super.onPause()
    }

    override fun onStop() {
        dismissDialog()
        super.onStop()
    }

    override fun onDestroy() {
        cancelSendGuard()
        clearClipRunnable?.let { mainHandler.removeCallbacks(it) }
        clearClipRunnable = null
        mainHandler.removeCallbacksAndMessages(null)
        dismissDialog()
        clearSensitiveInputs()
        if (::chatBox.isInitialized) {
            chatBox.removeAllViews()
        }
        if (core.ui === this) {
            core.ui = null
        }
        super.onDestroy()
    }

    private fun dismissDialog() {
        try {
            activeDialog?.dismiss()
        } catch (_: Exception) {
        } finally {
            activeDialog = null
        }
    }

    // Android 12+ needs BLUETOOTH_CONNECT and BLUETOOTH_SCAN
    // (cancelDiscovery() requires BLUETOOTH_SCAN).
    fun missingPerms(): List<String> {
        val l = ArrayList<String>()
        if (Build.VERSION.SDK_INT >= 31) {
            l.add(Manifest.permission.BLUETOOTH_CONNECT)
            l.add(Manifest.permission.BLUETOOTH_SCAN)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            l.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        return l.filter { perm ->
            checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED
        }
    }

    fun startMeshService() {
        if (serviceStarted || locked) return
        try {
            val i = Intent(this, MeshService::class.java)
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(i)
            } else {
                startService(i)
            }
            serviceStarted = true
        } catch (_: Exception) {
            core.say(core.tr("[!] Layanan latar belakang gagal dijalankan", "[!] Background service could not start"), YEL)
            try {
                core.startMesh()
                serviceStarted = true
            } catch (inner: Exception) {
                core.say("[!] mesh: ${inner.message}", YEL)
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onRequestPermissionsResult(r: Int, p: Array<out String>, g: IntArray) {
        @Suppress("DEPRECATION")
        super.onRequestPermissionsResult(r, p, g)
        if (r == REQ_PIN_PERMS) {
            val action = pendingPinAction
            pendingPinAction = null
            if (g.isNotEmpty() && g.all { it == PackageManager.PERMISSION_GRANTED }) {
                action?.invoke()
            } else {
                core.say(I18n.permNeeded(core.lang), YEL)
            }
            return
        }
        if (r != REQ_PERMS) return
        val btOk = Build.VERSION.SDK_INT < 31 ||
            (checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED &&
                checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED)
        if (btOk) {
            startMeshService()
        } else {
            core.say(I18n.permNeeded(core.lang), YEL)
        }
    }

    override fun onItem(item: ChatItem) {
        runOnUiThread {
            if (!isFinishing && !isDestroyed && !locked) {
                addBubble(item)
            }
        }
    }

    override fun onItemsChanged() {
        runOnUiThread {
            if (!isFinishing && !isDestroyed && !locked) {
                rebuildChat()
            }
        }
    }

    override fun onContacts() {
        runOnUiThread {
            if (!isFinishing && !isDestroyed && !locked) {
                refreshContacts()
            }
        }
    }

    // ---------- theme helpers ----------

    fun theme(): Theme {
        val base = THEMES[core.themeIdx.coerceIn(0, THEMES.size - 1)]
        val i = core.accentIdx
        return if (i in ACCENTS.indices) base.withAccent(ACCENTS[i].second) else base
    }

    fun dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    fun roundBg(color: Int, tl: Int, tr: Int, br: Int, bl: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(color)
            val a = dp(tl).toFloat()
            val b = dp(tr).toFloat()
            val c = dp(br).toFloat()
            val d = dp(bl).toFloat()
            setCornerRadii(floatArrayOf(a, a, b, b, c, c, d, d))
        }

    fun ovalBg(color: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(color)
        }

    fun accentBg(bar: Int, fill: Int): LayerDrawable {
        val ld = LayerDrawable(
            arrayOf(
                roundBg(bar, 8, 8, 8, 8),
                roundBg(fill, 0, 8, 8, 0)
            )
        )
        ld.setLayerInset(1, dp(3), 0, 0, 0)
        return ld
    }

    fun applyTheme() {
        val t = theme()
        rootView.setBackgroundColor(t.bgc)
        scroll.setBackgroundColor(t.bgc)
        listScroll.setBackgroundColor(t.bgc)
        backTv.setTextColor(t.hdt)
        headerBar.setBackgroundColor(t.hd)
        targetBar.setBackgroundColor(t.hd)
        logoIv.background = ovalBg(t.acc)
        logoIv.setColorFilter(t.accT)
        titleTv.setTextColor(t.hdt)
        subTv.setTextColor(t.sub)
        menuTv.setTextColor(t.hdt)
        applyAvatar()
        statusTv.setBackgroundColor(mixColor(t.hd, t.bgc, 0.5f))
        statusTv.setTextColor(t.sub)
        inputBar.setBackgroundColor(t.bar)
        msg.setTextColor(t.inT)
        msg.setHintTextColor(t.tm)
        msg.background = roundBg(t.field, 10, 10, 10, 10)
        sendTv.background = roundBg(t.acc, 10, 10, 10, 10)
        sendTv.setTextColor(t.accT)
        sendTv.alpha = if (sending) 0.45f else 1f

        if (Build.VERSION.SDK_INT >= 21) {
            @Suppress("DEPRECATION")
            run {
                window.statusBarColor = t.hd
                window.navigationBarColor = t.bar
            }
        }
        if (Build.VERSION.SDK_INT >= 23) {
            @Suppress("DEPRECATION")
            val f = window.decorView.systemUiVisibility
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = if (t.light) {
                f or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
            } else {
                f and View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv()
            }
        }
        refreshContacts()
        if (!locked) {
            rebuildChat()
        }
    }

    // ---------- avatar ----------

    private fun photoFile() = java.io.File(filesDir, "profile.jpg")

    private fun loadAvatar() {
        avatarBmp = try {
            if (photoFile().exists()) {
                BitmapFactory.decodeFile(photoFile().absolutePath)
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun applyAvatar() {
        val t = theme()
        val bmp = avatarBmp
        if (bmp != null) {
            avatarTv.background = BitmapDrawable(resources, bmp)
            avatarTv.text = ""
        } else {
            avatarTv.background = roundBg(t.acc, 10, 10, 10, 10)
            avatarTv.text = "M"
        }
        avatarTv.setTextColor(t.accT)
    }

    private fun pickPhoto() {
        if (locked || authing) return
        val i = Intent(Intent.ACTION_GET_CONTENT).apply {
            type = "image/*"
            addCategory(Intent.CATEGORY_OPENABLE)
        }
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(i, REQ_PHOTO)
        } catch (_: Exception) {
        }
    }

    private fun removeAvatar() {
        photoFile().delete()
        avatarBmp = null
        applyAvatar()
    }

    private fun saveAvatar(uri: Uri) {
        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, bounds)
            }
            var sample = 1
            while (bounds.outWidth / (sample * 2) >= AVATAR_PX &&
                bounds.outHeight / (sample * 2) >= AVATAR_PX
            ) {
                sample *= 2
            }

            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            val raw = contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, opts)
            } ?: return

            var deg = 0f
            if (Build.VERSION.SDK_INT >= 24) {
                contentResolver.openInputStream(uri)?.use {
                    val o = android.media.ExifInterface(it).getAttributeInt(
                        android.media.ExifInterface.TAG_ORIENTATION,
                        android.media.ExifInterface.ORIENTATION_NORMAL
                    )
                    deg = when (o) {
                        android.media.ExifInterface.ORIENTATION_ROTATE_90 -> 90f
                        android.media.ExifInterface.ORIENTATION_ROTATE_180 -> 180f
                        android.media.ExifInterface.ORIENTATION_ROTATE_270 -> 270f
                        else -> 0f
                    }
                }
            }

            val side = minOf(raw.width, raw.height)
            val sq = Bitmap.createBitmap(
                raw, (raw.width - side) / 2, (raw.height - side) / 2,
                side, side, Matrix().apply { postRotate(deg) }, true
            )
            val out = Bitmap.createScaledBitmap(sq, AVATAR_PX, AVATAR_PX, true)

            photoFile().outputStream().use {
                out.compress(Bitmap.CompressFormat.JPEG, 90, it)
            }
            avatarBmp = out
            applyAvatar()
        } catch (_: Exception) {
            core.say(core.tr("[!] Foto tidak bisa dimuat", "[!] Photo could not be loaded"), YEL)
        }
    }

    // ---------- chat bubbles ----------

    fun isNearBottom(): Boolean {
        val lastChild = chatBox.getChildAt(chatBox.childCount - 1) ?: return true
        val diff = lastChild.bottom - (scroll.height + scroll.scrollY)
        return diff <= dp(NEAR_BOTTOM_DP)
    }

    // Scroll to the bottom without moving focus away from the input box
    // (fullScroll(FOCUS_DOWN) would also move focus to another view).
    private fun scrollToBottom() {
        scroll.post { scroll.scrollTo(0, chatBox.bottom) }
    }

    fun formatStamp(ts: Long): String {
        return try {
            timeFmt.format(java.util.Date(ts))
        } catch (_: Exception) {
            "--:--"
        }
    }

    fun bubbleView(item: ChatItem): View {
        val t = theme()
        val screenW = resources.displayMetrics.widthPixels
        val maxW = (screenW * 0.78f).toInt()
        val lp = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
        lp.topMargin = dp(4)
        lp.bottomMargin = dp(4)

        if (item.kind == 0) {
            val tv = TextView(this).apply {
                text = item.text
                textSize = 12f
                gravity = Gravity.CENTER
                setTextColor(if (item.tag == YEL) t.warn else t.sub)
                background = roundBg(t.inB, 12, 12, 12, 12)
                setPadding(dp(10), dp(4), dp(10), dp(4))
                maxWidth = (screenW * 0.9f).toInt()
                setTextIsSelectable(true)
            }
            lp.gravity = Gravity.CENTER_HORIZONTAL
            tv.layoutParams = lp
            return tv
        }

        val out = item.kind == 2
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        // Children of a WRAP_CONTENT column must be WRAP_CONTENT too. addView(child) without
        // params gives MATCH_PARENT, and LinearLayout then sizes the whole bubble to the
        // narrowest sibling (the timestamp), so the text wraps one letter per line.
        fun wrapLp() = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        )

        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = if (out) roundBg(t.outB, 8, 8, 8, 8) else accentBg(t.acc, t.inB)
            setPadding(dp(if (out) 12 else 15), dp(8), dp(12), dp(8))
        }

        if (!out && item.who.isNotEmpty()) {
            box.addView(TextView(this).apply {
                text = item.who
                textSize = 12f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (item.tag == GREEN) t.acc else t.warn)
                maxWidth = maxW
            }, wrapLp())
        }

        // Android sizes the bubble (WRAP_CONTENT) up to maxW,
        // then wraps the text with no limit on the number of lines.
        val sealLocked = !out && item.sealState == 1
        val idLang = core.lang == Lang.ID
        // Sealed messages show only their random-looking code, on both phones. The sender
        // can tap their own message to read it (this phone only, nothing is sent).
        val codeText = when {
            sealLocked -> item.text
            out && item.sealState in 1..2 -> item.code
            else -> ""
        }
        val showCode = codeText.isNotEmpty()
        val codePreview = codeText.take(SEALED_PREVIEW_CHARS) +
            (if (codeText.length > SEALED_PREVIEW_CHARS) "…" else "")
        val msgTv = TextView(this).apply {
            text = if (showCode) codePreview else item.text
            if (showCode) typeface = Typeface.MONOSPACE
            textSize = if (showCode) 12f else 15f
            setTextColor(if (sealLocked) t.sub else if (out) t.outT else t.inT)
            if (showCode && out) {
                var plain = false
                setOnClickListener {
                    plain = !plain
                    text = if (plain) item.text else codePreview
                    typeface = if (plain) Typeface.DEFAULT else Typeface.MONOSPACE
                    textSize = if (plain) 15f else 12f
                }
            }
            maxWidth = maxW
            maxLines = Int.MAX_VALUE
            ellipsize = null
            setPadding(0, 0, dp(4), 0)
        }
        box.addView(
            msgTv,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        if (sealLocked) {
            box.addView(TextView(this).apply {
                text = if (idLang) "🔒 Terkunci. Menunggu kode buka dari pengirim"
                else "🔒 Locked. Waiting for the sender's unlock code"
                textSize = 11f
                setTextColor(t.warn)
                setPadding(0, dp(4), 0, 0)
            }, wrapLp())
        }
        if (out && item.sealState in 1..2) {
            box.addView(TextView(this).apply {
                text = when {
                    item.sealState == 1 && idLang -> "🔑 Kirim kode buka"
                    item.sealState == 1 -> "🔑 Send unlock code"
                    idLang -> "🔑 Kode terkirim. Kirim ulang"
                    else -> "🔑 Code sent. Send again"
                }
                textSize = 12f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(t.acc)
                setPadding(0, dp(6), 0, dp(2))
                isClickable = true
                setOnClickListener { core.sendUnlock(item.sealId) }
            }, wrapLp())
        }
        col.addView(box, wrapLp())

        val metaLp = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { gravity = if (out) Gravity.END else Gravity.START }
        col.addView(
            TextView(this).apply {
                text = formatStamp(item.ts) + (if (!out) "" else if (item.pending) " …" else if (item.acked) " ✓✓" else " ✓")
                textSize = 11f
                setTextColor(t.tm)
                setPadding(dp(4), dp(3), dp(4), 0)
            },
            metaLp
        )

        lp.gravity = if (out) Gravity.END else Gravity.START
        col.layoutParams = lp
        return col
    }

    fun addBubble(item: ChatItem) {
        if (item.kind == 0) {
            showStatus(item)
            return
        }
        val stickBottom = item.kind == 2 || isNearBottom()
        chatBox.addView(bubbleView(item))
        while (chatBox.childCount > MAX_BUBBLES) {
            chatBox.removeViewAt(0)
        }
        if (stickBottom) {
            scrollToBottom()
        }
    }

    // While a PIN search runs, its messages also pop up as a toast, because the
    // status strip is small and easy to miss. The search ends on "[ok]" or "[!]".
    private var pinWatch = false

    private fun showStatus(item: ChatItem) {
        if (pinWatch) {
            android.widget.Toast.makeText(this, item.text, android.widget.Toast.LENGTH_LONG).show()
            if (!item.text.startsWith("[..]")) pinWatch = false
        }
        statusTv.text = item.text
        statusTv.setTextColor(if (item.tag == YEL) theme().warn else theme().sub)
        mainHandler.removeCallbacks(restoreSub)
        mainHandler.postDelayed(restoreSub, 5000L)
    }

    fun updateStatus() {
        val n = synchronized(core.contacts) { core.contacts.size }
        statusTv.text = I18n.meshStatus(core.lang, n)
    }

    fun rebuildChat() {
        chatBox.removeAllViews()
        val snap = synchronized(core.items) { ArrayList(core.items) }
        for (item in snap) {
            if (item.kind == 0) continue
            chatBox.addView(bubbleView(item))
        }
        scrollToBottom()
    }

    // ---------- layout ----------

    fun ui() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        rootView = root

        // FIX 4: Android 15+ (target SDK 35) forces edge-to-edge, so the system
        // bars and the keyboard (IME) are no longer subtracted automatically.
        // Pad the root by their insets so the input box is never covered.
        if (Build.VERSION.SDK_INT >= 35) {
            root.setOnApplyWindowInsetsListener { v, insets ->
                val b = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.ime()
                )
                v.setPadding(b.left, b.top, b.right, b.bottom)
                WindowInsets.CONSUMED
            }
        }

        headerBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(8), dp(4), dp(8))
        }

        backTv = TextView(this).apply {
            text = "‹"
            textSize = 28f
            gravity = Gravity.CENTER
            setPadding(dp(4), 0, dp(10), dp(4))
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { showList() }
        }
        headerBar.addView(backTv, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        avatarTv = TextView(this).apply {
            text = "M"
            textSize = 16f
            gravity = Gravity.CENTER
            typeface = Typeface.DEFAULT_BOLD
        }
        avatarTv.outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(v: View, o: Outline) {
                o.setRoundRect(0, 0, v.width, v.height, dp(10).toFloat())
            }
        }
        avatarTv.clipToOutline = true
        avatarTv.setOnClickListener { pickPhoto() }
        avatarTv.setOnLongClickListener {
            removeAvatar()
            true
        }
        headerBar.addView(avatarTv, LinearLayout.LayoutParams(dp(40), dp(40)))

        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(8), 0)
        }
        // My username, with the mesh logo as a small badge next to it.
        // It is looked up by name at runtime, so the build does not fail
        // if mesh_logo_96.png is missing from res/drawable.
        val logoRes = resources.getIdentifier("mesh_logo_96", "drawable", packageName)
        logoIv = ImageView(this).apply {
            if (logoRes != 0) setImageResource(logoRes)
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(dp(3), dp(3), dp(3), dp(3))
            visibility = if (logoRes != 0) View.VISIBLE else View.GONE
        }
        titleTv = TextView(this).apply {
            text = core.username
            textSize = 17f
            typeface = Typeface.DEFAULT_BOLD
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            maxWidth = dp(200)
            setOnClickListener { usernameDialog() }
        }
        subTv = TextView(this).apply {
            textSize = 11f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        val nameRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        nameRow.addView(titleTv)
        nameRow.addView(
            logoIv,
            LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginStart = dp(5) }
        )
        col.addView(nameRow)
        col.addView(subTv)
        headerBar.addView(col, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        menuTv = TextView(this).apply {
            text = "⋮"
            textSize = 24f
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(4), dp(14), dp(4))
            isClickable = true
            isFocusable = true
            setOnClickListener { showMenu() }
        }
        headerBar.addView(menuTv)
        root.addView(headerBar)

        statusTv = TextView(this).apply {
            textSize = 12f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dp(14), dp(6), dp(14), dp(6))
        }
        root.addView(statusTv)

        listBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        listScroll = ScrollView(this).apply { addView(listBox) }
        root.addView(listScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        targetBar = FrameLayout(this).apply { setPadding(dp(12), dp(2), dp(12), dp(2)) }
        spin = Spinner(this)
        targetBar.addView(spin)
        root.addView(targetBar)

        chatBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        scroll = ScrollView(this).apply { addView(chatBox) }
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        inputBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(6), dp(8), dp(6))
        }

        msg = EditText(this).apply {
            maxLines = 4
            textSize = 15f
            filters = arrayOf(InputFilter.LengthFilter(MAX_MSG_LEN))
            // FIX 2: disable the fullscreen "extract mode" keyboard that
            // covers the whole chat in landscape.
            imeOptions = EditorInfo.IME_ACTION_SEND or
                EditorInfo.IME_FLAG_NO_EXTRACT_UI or
                EditorInfo.IME_FLAG_NO_FULLSCREEN
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_CAP_SENTENCES or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setPadding(dp(16), dp(10), dp(16), dp(10))
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_SEND) {
                    send()
                    true
                } else {
                    false
                }
            }
        }
        inputBar.addView(msg, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        sendTv = TextView(this).apply {
            text = "↑"
            textSize = 20f
            gravity = Gravity.CENTER
            typeface = Typeface.DEFAULT_BOLD
            isClickable = true
            isFocusable = true
            setOnClickListener { send() }
        }
        // Long distance: the MeshChat logo opens copy and paste through WhatsApp.
        val waIv = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            contentDescription = core.tr("Kirim jarak jauh lewat WA", "Send long distance via WhatsApp")
            setPadding(dp(4), dp(4), dp(4), dp(4))
            isClickable = true
            isFocusable = true
            setOnClickListener { waDialog() }
        }
        val waLp = LinearLayout.LayoutParams(dp(44), dp(44))
        waLp.leftMargin = dp(8)
        inputBar.addView(waIv, waLp)

        val sendLp = LinearLayout.LayoutParams(dp(44), dp(44))
        sendLp.leftMargin = dp(8)
        inputBar.addView(sendTv, sendLp)
        root.addView(inputBar)

        setContentView(root)
        applyScreenMode()
    }

    // ---------- contact list (first screen) ----------

    // Shows either the contact list or one chat room. The app opens on the list.
    fun applyScreenMode() {
        val chat = !inList
        listScroll.visibility = if (chat) View.GONE else View.VISIBLE
        targetBar.visibility = if (chat) View.VISIBLE else View.GONE
        scroll.visibility = if (chat) View.VISIBLE else View.GONE
        inputBar.visibility = if (chat) View.VISIBLE else View.GONE
        backTv.visibility = if (chat) View.VISIBLE else View.GONE
        avatarTv.visibility = if (chat) View.GONE else View.VISIBLE
        if (chat) scrollToBottom()
    }

    fun showList() {
        inList = true
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager
        imm.hideSoftInputFromWindow(msg.windowToken, 0)
        refreshList()
        applyScreenMode()
    }

    private fun openChat(key: String) {
        val keys = synchronized(core.contacts) { core.contacts.keys.toList() }
        val i = keys.indexOf(key)
        if (i >= 0) spin.setSelection(i)
        inList = false
        applyTexts()
        applyScreenMode()
    }

    private fun listRow(title: String, subtitle: String, onClick: () -> Unit): View {
        val t = theme()
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = roundBg(t.bar, 10, 10, 10, 10)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        row.addView(TextView(this).apply {
            text = title
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(t.hdt)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        })
        if (subtitle.isNotEmpty()) {
            row.addView(TextView(this).apply {
                text = subtitle
                textSize = 12f
                typeface = Typeface.MONOSPACE
                setTextColor(t.sub)
                maxLines = 1
            })
        }
        row.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(8) }
        return row
    }

    fun refreshList() {
        if (!::listBox.isInitialized) return
        val l = core.lang
        listBox.removeAllViews()
        val keys = synchronized(core.contacts) { core.contacts.keys.toList() }
        for (k in keys) {
            val code = try { pinOf(ub(k)) } catch (_: Exception) { "" }
            listBox.addView(listRow(core.label(k), code) { openChat(k) })
        }
        if (keys.isEmpty()) {
            listBox.addView(TextView(this).apply {
                text = core.tr("Belum ada kontak. Pastikan HP teman sudah dipasangkan (pair) di Bluetooth dan MeshChat terbuka, atau tambah lewat PIN.", "No contacts yet. Pair your friend's phone over Bluetooth with MeshChat open, or add them by PIN.")
                textSize = 13f
                setTextColor(theme().sub)
                setPadding(dp(6), dp(10), dp(6), dp(10))
            })
        }
        listBox.addView(listRow("+ PIN", "") { pinDialog() })
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (!inList && !locked) {
            showList()
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    fun applyTexts() {
        updateStatus()
        val l = core.lang
        subTv.text = I18n.header(l)
        msg.hint = I18n.msgHint(l)
        sendTv.contentDescription = I18n.sendBtn(l)
        logoIv.contentDescription = "MeshChat"
    }

    // ---------- menu and dialogs ----------

    fun plain(s: String): String = s.removePrefix("[ ").removeSuffix(" ]")

    fun showMenu() {
        if (locked || isFinishing || isDestroyed) return
        val l = core.lang
        val menuItems = mutableListOf(
            plain(I18n.actionBtn(l)),
            plain(I18n.copyBtn(l)),
            "${I18n.menuTheme(l)}: ${theme().name}",
            "${I18n.menuLanguage(l)}: ${core.lang.label}",
            plain(I18n.lockBtn(l, core.appLock)),
            I18n.menuProfile(l)
        )
        val key = selectedKey()
        val kemEnabled = key != null && core.usesKem1024(key)
        menuItems.add(if (kemEnabled) "ML-KEM-1024: ON" else "ML-KEM-1024: OFF")
        val doubleEnabled = key != null && core.usesChaChaForContact(key)
        menuItems.add(
            if (doubleEnabled) core.tr("Lapisan ChaCha20-Poly1305: ON", "ChaCha20-Poly1305 layer: ON") else core.tr("Lapisan ChaCha20-Poly1305: OFF", "ChaCha20-Poly1305 layer: OFF")
        )
        val contactShareIndex = menuItems.size
        menuItems.add(
            if (core.shareContactDirectory) core.tr("Bagikan daftar kontak: ON", "Share contact directory: ON")
            else core.tr("Bagikan daftar kontak: OFF", "Share contact directory: OFF")
        )

        val jitterIndex = menuItems.size
        menuItems.add("${I18n.menuJitter(l)}: ${jitterName(core.jitterLevel)}")

        val gostIndex = menuItems.size
        menuItems.add(core.tr("Lapisan Kuznyechik (GOST): ${if (core.gostLayer) "ON" else "OFF"}", "Kuznyechik (GOST) layer: ${if (core.gostLayer) "ON" else "OFF"}"))

        val soundIndex = menuItems.size
        menuItems.add(core.tr("Nada dering: ${if (core.soundOn) "ON" else "OFF"}", "Ringtone: ${if (core.soundOn) "ON" else "OFF"}"))

        val ackIndex = menuItems.size
        menuItems.add(
            (if (l == Lang.ID) "Tanda diterima (✓✓): " else "Delivery confirmation (✓✓): ") +
                (if (core.ackOn) "ON" else "OFF")
        )

        val fsIndex = menuItems.size
        menuItems.add(
            (if (l == Lang.ID) "Forward secrecy (kunci harian): " else "Forward secrecy (daily keys): ") +
                (if (core.fsOn) "ON" else "OFF")
        )

        val sealIndex = menuItems.size
        menuItems.add(
            (if (l == Lang.ID) "Pesan terkunci (kode buka dari pengirim): " else "Sealed messages (unlock code from sender): ") +
                (if (core.sealMode) "ON" else "OFF")
        )

        val pinIndex = menuItems.size
        menuItems.add("PIN")

        val waIndex = menuItems.size
        menuItems.add(if (l == Lang.ID) "Pesan lewat WA (salin/tempel)" else "Copy/paste messages (WhatsApp)")

        val phraseIndex = menuItems.size
        menuItems.add(core.tr("Frasa pemulihan (BIP-39)", "Recovery phrase (BIP-39)"))

        val passwordIndex = menuItems.size
        menuItems.add(if (core.hasAppPassword()) core.tr("Kata sandi aplikasi: ON", "App password: ON") else core.tr("Kata sandi aplikasi: OFF", "App password: OFF"))

        // One color per group of settings, so the list is easy to scan.
        val t = theme()
        val blue = 0xFF4FC3F7.toInt()
        val purple = 0xFFBA68C8.toInt()
        val green = 0xFF66BB6A.toInt()
        val orange = 0xFFFFB74D.toInt()
        val pink = 0xFFF06292.toInt()
        val menuColors = menuItems.indices.map { i ->
            when {
                i == 0 || i == 1 -> blue
                i == 2 || i == 3 || i == 5 -> purple
                i == 4 -> green
                i == pinIndex || i == passwordIndex -> pink
                i == soundIndex -> blue
                i == contactShareIndex || i == jitterIndex -> orange
                else -> green
            }
        }

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setCustomTitle(dialogTitle(
                when (l) {
                    Lang.ID -> "⚙  Pengaturan"
                    Lang.RU -> "⚙  Настройки"
                    Lang.DE -> "⚙  Einstellungen"
                    else -> "⚙  Settings"
                }
            ))
            .setAdapter(colorMenuAdapter(menuItems, menuColors)) { _, which ->
                if (which == waIndex) {
                    waDialog()
                } else if (which == passwordIndex) {
                    passwordSettingsDialog()
                } else if (which == phraseIndex) {
                    phraseDialog()
                } else if (which == pinIndex) {
                    pinDialog()
                } else if (which == sealIndex) {
                    core.updateSealMode(!core.sealMode)
                    core.say(
                        if (core.sealMode) core.tr("[ok] Pesan terkunci aktif", "[ok] Sealed messages enabled")
                        else core.tr("[ok] Pesan terkunci nonaktif", "[ok] Sealed messages disabled"),
                        GREEN
                    )
                } else if (which == fsIndex) {
                    core.updateFs(!core.fsOn)
                    core.say(
                        if (core.fsOn) core.tr("[ok] Forward secrecy aktif (kedua HP harus memakai versi terbaru)", "[ok] Forward secrecy on (needs the latest version on both phones)")
                        else core.tr("[ok] Forward secrecy nonaktif", "[ok] Forward secrecy off"),
                        GREEN
                    )
                } else if (which == ackIndex) {
                    core.updateAck(!core.ackOn)
                    core.say(
                        if (core.ackOn) core.tr("[ok] Tanda diterima aktif", "[ok] Delivery confirmation on") else core.tr("[ok] Tanda diterima nonaktif", "[ok] Delivery confirmation off"),
                        GREEN
                    )
                } else if (which == soundIndex) {
                    core.updateSound(!core.soundOn)
                    core.say(
                        if (core.soundOn) core.tr("[ok] Nada dering menyala", "[ok] Ringtone on") else core.tr("[ok] Nada dering mati", "[ok] Ringtone off"),
                        GREEN
                    )
                } else if (which == gostIndex) {
                    core.updateGostLayer(!core.gostLayer)
                    core.say(
                        if (core.gostLayer) core.tr("[ok] Lapisan Kuznyechik aktif", "[ok] Kuznyechik layer enabled")
                        else core.tr("[ok] Lapisan Kuznyechik nonaktif", "[ok] Kuznyechik layer disabled"),
                        GREEN
                    )
                } else if (which == jitterIndex) {
                    jitterDialog()
                } else if (which == contactShareIndex) {
                    core.updateContactSharing(!core.shareContactDirectory)
                    core.say(
                        if (core.shareContactDirectory) core.tr("[ok] Berbagi daftar kontak aktif", "[ok] Contact directory sharing enabled")
                        else core.tr("[ok] Berbagi daftar kontak nonaktif", "[ok] Contact directory sharing disabled"),
                        GREEN
                    )
                } else when (which) {
                    0 -> verifyDialog()
                    1 -> copyLast()
                    2 -> themeDialog()
                    3 -> langDialog()
                    4 -> toggleLock()
                    5 -> profileDialog()
                    6 -> {
                        val key = selectedKey()
                        if (key == null) {
                            core.say(I18n.needInput(core.lang), YEL)
                        } else {
                            val enabled = !core.usesKem1024(key)
                            if (!core.setKem1024ForContact(key, enabled)) {
                                core.say(core.tr("[!] Kontak ini belum menyatakan mendukung ML-KEM-1024", "[!] This contact has not announced ML-KEM-1024 support"), YEL)
                            } else {
                                core.say(
                                    if (enabled) core.tr("[ok] ML-KEM-1024 dipilih", "[ok] ML-KEM-1024 selected")
                                    else core.tr("[ok] ML-KEM-768 dipilih", "[ok] ML-KEM-768 selected"),
                                    GREEN
                                )
                            }
                        }
                    }
                    7 -> {
                        val key = selectedKey()
                        if (key == null) {
                            core.say(I18n.needInput(core.lang), YEL)
                        } else {
                            val enabled = !core.usesChaChaForContact(key)
                            if (!core.setChaChaForContact(key, enabled)) {
                                core.say(core.tr("[!] Enkripsi ganda memerlukan kontak yang mendukung protokol v2", "[!] Double encryption requires this contact to support protocol v2"), YEL)
                            } else {
                                core.say(
                                    if (enabled) core.tr("[ok] Lapisan ChaCha20-Poly1305 aktif", "[ok] ChaCha20-Poly1305 layer enabled")
                                    else core.tr("[ok] Lapisan ChaCha20-Poly1305 nonaktif", "[ok] ChaCha20-Poly1305 layer disabled"),
                                    GREEN
                                )
                            }
                        }
                    }
                }
            }
            .show()
        styleListDialog(activeDialog)
    }

    // ---------- copy and paste through WhatsApp ----------

    private fun waDialog() {
        if (locked || isFinishing || isDestroyed) return
        val items = arrayOf(
            core.tr("1. Salin kunci saya", "1. Copy my key"),
            core.tr("2. Kunci pesan di kotak teks, lalu salin", "2. Encrypt the message in the text box, then copy"),
            core.tr("3. Tempel dari WA", "3. Paste from WhatsApp")
        )
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setCustomTitle(dialogTitle(core.tr("Jarak jauh (lewat WA)", "Long distance (via WhatsApp)")))
            .setItems(items) { _, i ->
                when (i) {
                    0 -> Thread {
                        val card = core.exportKeyCard()
                        runOnUiThread { copyForSharing(card) }
                    }.start()
                    1 -> {
                        val text = msg.text.toString().trim().take(MAX_MSG_LEN)
                        val key = selectedKey()
                        if (text.isEmpty() || key == null) {
                            core.say(core.tr("[!] Pilih kontak (mode kontak) dan tulis pesannya dulu", "[!] First pick a contact (contact mode) and type the message"), YEL)
                        } else {
                            Thread {
                                val out = core.exportMessage(text, key)
                                if (out != null) runOnUiThread {
                                    copyForSharing(out)
                                    msg.text.clear()
                                }
                            }.start()
                        }
                    }
                    else -> {
                        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                        Thread { core.importText(clip) }.start()
                    }
                }
            }
            .show()
        styleListDialog(activeDialog)
    }

    // Public keys and encrypted text only, so the clipboard is not wiped.
    private fun copyForSharing(value: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("meshchat", value))
        core.say(core.tr("[ok] Disalin. Tempel di WA", "[ok] Copied. Paste it in WhatsApp"), GREEN)
    }

    // ---------- colored dialogs ----------

    private fun dialogTitle(text: String): TextView {
        val t = theme()
        return TextView(this).apply {
            this.text = text
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(t.acc)
            setPadding(dp(20), dp(16), dp(20), dp(10))
            setBackgroundColor(t.bar)
        }
    }

    // Rows with a colored bar on the left. A trailing "ON" is green and "OFF" is red.
    private fun colorMenuAdapter(items: List<String>, colors: List<Int>): ArrayAdapter<String> {
        val t = theme()
        return object : ArrayAdapter<String>(this@MainActivity, 0, items) {
            override fun getView(i: Int, v: View?, g: ViewGroup): View {
                val row = LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(16), dp(12), dp(16), dp(12))
                }
                row.addView(
                    View(this@MainActivity).apply { background = roundBg(colors[i], 4, 4, 4, 4) },
                    LinearLayout.LayoutParams(dp(4), dp(26)).apply { marginEnd = dp(14) }
                )
                val label = items[i]
                val sp = android.text.SpannableString(label)
                val on = label.endsWith(": ON")
                val off = label.endsWith(": OFF")
                if (on || off) {
                    val start = label.lastIndexOf(':') + 2
                    sp.setSpan(
                        android.text.style.ForegroundColorSpan(
                            if (on) 0xFF66BB6A.toInt() else 0xFFEF5350.toInt()
                        ),
                        start, label.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    sp.setSpan(
                        android.text.style.StyleSpan(Typeface.BOLD),
                        start, label.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }
                row.addView(TextView(this@MainActivity).apply {
                    text = sp
                    textSize = 15f
                    setTextColor(t.hdt)
                })
                return row
            }
        }
    }

    // Dialog background and dividers follow the selected theme.
    private fun styleListDialog(d: AlertDialog?) {
        d ?: return
        val t = theme()
        d.window?.setBackgroundDrawable(roundBg(t.bar, 16, 16, 16, 16))
        d.listView?.apply {
            setBackgroundColor(t.bar)
            divider = android.graphics.drawable.ColorDrawable(mixColor(t.bar, t.sub, 0.25f))
            dividerHeight = 1
        }
    }

    fun pinDialog() {
        if (locked || isFinishing || isDestroyed) return
        val pin = pinOf(core.ident.pubDer)
        val t = theme()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(12), dp(20), dp(6))
        }
        box.addView(TextView(this).apply {
            text = core.tr("Cara menghubungkan 2 HP (tanpa pair di pengaturan Bluetooth):\n", "How to connect 2 phones (no pairing in Bluetooth settings):\n") +
                core.tr("1. Di HP A: tekan TUNJUKKAN KODE SAYA. Biarkan layar terbuka.\n", "1. On phone A: tap SHOW MY CODE. Keep the screen open.\n") +
                core.tr("2. Di HP B: tekan SCAN KODE TEMAN, arahkan ke HP A.\n", "2. On phone B: tap SCAN FRIEND'S CODE and point it at phone A.\n") +
                core.tr("Kedua HP harus dekat, Bluetooth menyala, dan MeshChat terbuka.", "Both phones must be close, with Bluetooth on and MeshChat open.")
            textSize = 13f
            setTextColor(t.hdt)
            setPadding(0, 0, 0, dp(10))
        })
        box.addView(Button(this).apply {
            text = core.tr("1. TUNJUKKAN KODE SAYA", "1. SHOW MY CODE")
            setOnClickListener {
                dismissDialog()
                myCodeDialog()
            }
        })
        box.addView(Button(this).apply {
            text = core.tr("2. SCAN KODE TEMAN", "2. SCAN FRIEND'S CODE")
            setOnClickListener {
                dismissDialog()
                startScan()
            }
        })
        box.addView(TextView(this).apply {
            text = core.tr("Atau ketik PIN teman:", "Or type your friend's PIN:")
            textSize = 12f
            setTextColor(t.sub)
            setPadding(0, dp(12), 0, 0)
        })
        val friendInp = EditText(this).apply {
            hint = "XXXX-XXXX-XXXX"
            filters = arrayOf(InputFilter.LengthFilter(20))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
        }
        box.addView(friendInp)

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setCustomTitle(dialogTitle(core.tr("Hubungkan teman", "Connect a friend")))
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton(core.tr("TAMBAH", "ADD")) { _, _ ->
                val command = "/add ${friendInp.text}"
                pinWatch = true
                withPinPerms { core.send(command, null) {} }
            }
            .setNeutralButton(core.tr("SALIN PIN", "COPY PIN")) { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("pin", pin))
            }
            .setNegativeButton(core.tr("TUTUP", "CLOSE"), null)
            .show()
        styleListDialog(activeDialog)
    }

    // Shows my QR code and makes this phone visible, so the friend can find it.
    private fun myCodeDialog() {
        if (locked || isFinishing || isDestroyed) return
        val pin = pinOf(core.ident.pubDer)
        val t = theme()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(20), dp(12), dp(20), dp(6))
        }
        box.addView(ImageView(this).apply {
            setImageBitmap(qrBitmap(QrCode.build(pin, core.ident.pqPub), dp(220)))
            contentDescription = core.tr("Kode QR PIN saya", "My PIN QR code")
        })
        box.addView(TextView(this).apply {
            text = pin
            textSize = 18f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            gravity = Gravity.CENTER
            setTextColor(t.hdt)
            setPadding(0, dp(8), 0, dp(8))
        })
        box.addView(TextView(this).apply {
            text = core.tr("HP ini dibuat terlihat selama 5 menit. Biarkan layar ini terbuka sampai teman selesai scan.", "This phone is visible for 5 minutes. Keep this screen open until your friend has scanned it.")
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(t.sub)
        })
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setCustomTitle(dialogTitle(core.tr("Kode saya", "My code")))
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton(core.tr("TERLIHAT LAGI", "VISIBLE AGAIN")) { _, _ ->
                withPinPerms { requestVisible() }
            }
            .setNegativeButton(core.tr("TUTUP", "CLOSE"), null)
            .show()
        styleListDialog(activeDialog)
        // Make this phone visible right away, so the friend does not have to wait.
        withPinPerms { requestVisible() }
    }

    private fun requestVisible() {
        try {
            startActivity(
                Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE)
                    .putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 300)
            )
        } catch (_: Exception) {
            core.say(core.tr("[!] HP tidak bisa dibuat terlihat. Buka pengaturan Bluetooth lalu jadikan terlihat", "[!] Could not make the phone visible. Open Bluetooth settings and make it visible"), YEL)
        }
    }

    private fun qrBitmap(text: String, size: Int): Bitmap {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val px = IntArray(m.width * m.height) { i ->
            if (m.get(i % m.width, i / m.width)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        return Bitmap.createBitmap(px, m.width, m.height, Bitmap.Config.ARGB_8888)
    }

    private fun startScan() {
        val i = Intent(this, CaptureActivity::class.java)
            .setAction("com.google.zxing.client.android.SCAN")
            .putExtra("SCAN_FORMATS", "QR_CODE")
            .putExtra("BEEP_ENABLED", false)
            .putExtra("PROMPT_MESSAGE", core.tr("Arahkan ke kode QR teman", "Point at your friend's QR code"))
        @Suppress("DEPRECATION")
        startActivityForResult(i, REQ_SCAN)
    }

    private fun addByQr(code: String) {
        val parsed = QrCode.parse(code)
        if (parsed == null) {
            core.say(core.tr("[!] Itu bukan kode MeshChat", "[!] That is not a MeshChat code"), YEL)
            return
        }
        val (pin, pqHash) = parsed
        if (pqHash != null) core.expectPqKey(pin, pqHash)
        pinWatch = true
        withPinPerms { core.send("/add $pin", null) {} }
    }

    // Runs the action once the permissions for searching and being visible are granted.
    private fun withPinPerms(action: () -> Unit) {
        val need = if (Build.VERSION.SDK_INT >= 31) {
            listOf(
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE
            )
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        val miss = need.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (miss.isEmpty()) {
            action()
            return
        }
        pendingPinAction = action
        requestPermissions(miss.toTypedArray(), REQ_PIN_PERMS)
    }

    fun profileDialog() {
        if (locked || isFinishing || isDestroyed) return
        val t = theme()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(8))
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
        }
        ACCENTS.forEachIndexed { i, (_, c) ->
            val dot = View(this).apply {
                background = ovalBg(c).apply {
                    if (i == core.accentIdx) setStroke(dp(3), t.hdt)
                }
                setOnClickListener {
                    core.setAccent(i)
                    dismissDialog()
                    applyTheme()
                }
            }
            val lp = LinearLayout.LayoutParams(dp(34), dp(34))
            lp.setMargins(dp(4), dp(4), dp(4), dp(4))
            row.addView(dot, lp)
        }
        box.addView(row)
        box.addView(Button(this).apply {
            text = core.tr("UBAH USERNAME", "CHANGE USERNAME")
            setOnClickListener { usernameDialog() }
        })

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(I18n.menuProfile(core.lang))
            .setView(box)
            .setPositiveButton(core.tr("GANTI FOTO", "CHANGE PHOTO")) { _, _ -> pickPhoto() }
            .setNegativeButton(core.tr("HAPUS FOTO", "REMOVE PHOTO")) { _, _ -> removeAvatar() }
            .setNeutralButton(core.tr("WARNA BAWAAN", "DEFAULT COLOR")) { _, _ ->
                core.setAccent(-1)
                applyTheme()
            }
            .show()
    }

    private fun usernameDialog() {
        if (locked || isFinishing || isDestroyed) return
        val input = EditText(this).apply {
            hint = "Username"
            setText(core.username)
            filters = arrayOf(InputFilter.LengthFilter(32))
            inputType = InputType.TYPE_CLASS_TEXT
        }
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle("Username")
            .setView(input)
            .setPositiveButton(core.tr("SIMPAN", "SAVE")) { _, _ ->
                core.updateUsername(input.text.toString())
                titleTv.text = core.username
            }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
            .show()
    }

    private fun jitterName(level: Int): String {
        val range = Jitter.LEVELS[level]
        return if (level == 0) I18n.off(core.lang) else "${range.first}-${range.last} ms"
    }

    fun jitterDialog() {
        if (locked || isFinishing || isDestroyed) return
        val names = Array(Jitter.LEVELS.size) { jitterName(it) }
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(I18n.menuJitter(core.lang))
            .setItems(names) { _, i -> core.updateJitterLevel(i) }
            .show()
    }

    fun themeDialog() {
        if (locked || isFinishing || isDestroyed) return
        val names = THEMES.map { it.name }
        val colors = THEMES.map { it.acc }
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setCustomTitle(dialogTitle(I18n.menuTheme(core.lang)))
            .setAdapter(colorMenuAdapter(names, colors)) { _, i ->
                core.setTheme(i)
                applyTheme()
            }
            .show()
        styleListDialog(activeDialog)
    }

    fun langDialog() {
        if (locked || isFinishing || isDestroyed) return
        val names = Lang.entries.map {
            when (it) {
                Lang.EN -> "English"
                Lang.ID -> "Indonesia"
                Lang.RU -> "Русский"
                Lang.DE -> "Deutsch"
            }
        }.toTypedArray()

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(I18n.menuLanguage(core.lang))
            .setItems(names) { _, i ->
                core.updateLang(Lang.entries.getOrElse(i) { Lang.EN })
                applyTexts()
            }
            .show()
    }

    fun toggleLock() {
        val next = !core.appLock
        if (next && !deviceSecure()) {
            core.say(I18n.lockNoScreenLock(core.lang), YEL)
            return
        }
        core.updateAppLock(next)
        applyTexts()
        if (next) {
            engageLockUi()
            requestUnlock()
        } else {
            applyScreenSecurity(false)
        }
    }

    private fun scheduleClipboardWipe(copiedValue: String) {
        clearClipRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val current = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
                if (current == copiedValue) {
                    if (Build.VERSION.SDK_INT >= 28) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            } catch (_: Exception) {
            }
        }
        clearClipRunnable = r
        mainHandler.postDelayed(r, CLIP_CLEAR_MS)
    }

    fun copyLast() {
        var targetText: String? = core.lastMsg
        if (targetText.isNullOrEmpty()) {
            core.say(I18n.noMsg(core.lang), YEL)
            return
        }
        val clip = ClipData.newPlainText("meshchat", targetText)
        if (Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(clip)
        scheduleClipboardWipe(targetText)
        targetText = null
        core.say(I18n.copied(core.lang), DIM)
    }

    fun refreshContacts() {
        updateStatus()
        val t = theme()
        val p = spin.selectedItemPosition
        val names = synchronized(core.contacts) {
            core.contacts.keys.map { core.label(it) }
        }
        spin.adapter = object : ArrayAdapter<String>(
            this@MainActivity,
            android.R.layout.simple_spinner_dropdown_item,
            names
        ) {
            override fun getView(i: Int, v: View?, g: ViewGroup): View =
                (super.getView(i, v, g) as TextView).apply {
                    setTextColor(t.hdt)
                    textSize = 14f
                }

            override fun getDropDownView(i: Int, v: View?, g: ViewGroup): View =
                (super.getDropDownView(i, v, g) as TextView).apply {
                    setTextColor(t.hdt)
                    setBackgroundColor(t.bar)
                }
        }
        if (p in names.indices) {
            spin.setSelection(p)
        }
        refreshList()
    }

    fun selectedKey(): String? {
        val i = spin.selectedItemPosition
        val keys = synchronized(core.contacts) { core.contacts.keys.toList() }
        return if (i in keys.indices) keys[i] else null
    }

    fun verifyDialog() {
        if (locked || isFinishing || isDestroyed) return
        val k = selectedKey()
        if (k == null) {
            core.say(I18n.needInput(core.lang), YEL)
            return
        }
        val nm = synchronized(core.contacts) { core.contacts[k] } ?: "?"
        val ok = k in core.verified
        // The ML-DSA key is not covered by the EC fingerprint, so it is shown and compared
        // too. "-" means it has not been received yet (or the contact's app is older).
        val pqPeer = fpPq(core.contactPqKey(k))
        val pqNote = if (pqPeer == "-") {
            core.tr("\n(Kunci pasca-kuantum belum diterima, jadi belum ikut diperiksa. Verifikasi lagi nanti.)", "\n(Post-quantum key not received yet: this check does not cover it. Verify again later.)")
        } else {
            ""
        }

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(nm)
            .setMessage(
                core.tr("Sidik jari:\n${fpEc(ub(k))}\n\nSaya:\n${fpFull(core.ident.bundle)}\n\n", "Fingerprint:\n${fpEc(ub(k))}\n\nSelf:\n${fpFull(core.ident.bundle)}\n\n") +
                    core.tr("Kunci pasca-kuantum (ML-DSA, SHA-256):\n$pqPeer\n\n", "Post-quantum key (ML-DSA, SHA-256):\n$pqPeer\n\n") +
                    core.tr("Saya:\n${fpPq(core.ident.pqPub)}$pqNote\n\n", "Self:\n${fpPq(core.ident.pqPub)}$pqNote\n\n") +
                    core.tr("Cocokkan kedua nilai dengan yang tampil di bagian \"Saya\" pada HP kontak.\n\n", "Compare both values with what your contact's phone shows under \"Self\".\n\n") +
                    "ID: ${fpShort(k)} (${I18n.verifiedTag(core.lang, ok)})"
            )
            .setPositiveButton(if (ok) core.tr("BATALKAN VERIFIKASI", "UNVERIFY") else core.tr("VERIFIKASI ✓", "VERIFY ✓")) { _, _ ->
                core.setVerified(k, !ok)
                refreshContacts()
            }
            .setNegativeButton(core.tr("TUTUP", "CLOSE"), null)
            .show()
    }

    // ---------- app password (Argon2id) ----------

    private fun passwordField(label: String) = EditText(this).apply {
        hint = label
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    }

    // Argon2id takes a moment, so it runs off the UI thread.
    private fun inBackground(work: () -> Boolean, done: (Boolean) -> Unit) {
        Thread {
            val ok = try { work() } catch (_: Throwable) { false }
            mainHandler.post { if (!isFinishing && !isDestroyed) done(ok) }
        }.start()
    }

    private fun passwordUnlockDialog(note: String = "") {
        dismissDialog()
        val input = passwordField(core.tr("Kata sandi", "Password"))
        val d = AlertDialog.Builder(this)
            .setTitle(core.tr("MeshChat terkunci", "MeshChat is locked"))
            .setView(input)
            .setCancelable(false)
            .setPositiveButton(core.tr("BUKA", "OPEN")) { _, _ ->
                val password = input.text.toString()
                input.text.clear()
                val wait = core.passwordWaitMs()
                if (wait > 0L) {
                    passwordUnlockDialog("Tunggu ${(wait + 999) / 1000} detik")
                } else {
                    inBackground({ core.checkAppPassword(password) }) { ok ->
                        if (!locked) return@inBackground
                        if (ok) unlockNow() else passwordUnlockDialog(core.tr("Kata sandi salah", "Wrong password"))
                    }
                }
            }
            .setNegativeButton(core.tr("KELUAR", "EXIT")) { _, _ -> finish() }
            .create()
        if (note.isNotEmpty()) d.setMessage(note)
        activeDialog = d
        d.show()
    }

    private fun passwordSettingsDialog() {
        dismissDialog()
        val enabled = core.hasAppPassword()
        val old = passwordField(core.tr("Kata sandi sekarang", "Current password"))
        val first = passwordField(core.tr("Kata sandi baru (min ${AppPassword.MIN_LENGTH})", "New password (min ${AppPassword.MIN_LENGTH})"))
        val again = passwordField(core.tr("Ulangi kata sandi baru", "Repeat new password"))
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            if (enabled) addView(old)
            addView(first)
            addView(again)
        }
        val builder = AlertDialog.Builder(this)
            .setTitle(core.tr("Kata sandi aplikasi", "App password"))
            .setMessage(core.tr("Jika lupa, tidak bisa dipulihkan. Hapus data aplikasi berarti identitas dan kontak hilang.", "A forgotten password cannot be recovered. Clearing app data deletes your identity and contacts."))
            .setView(box)
            .setPositiveButton(core.tr("SIMPAN", "SAVE")) { _, _ ->
                val password = first.text.toString()
                if (password.length < AppPassword.MIN_LENGTH || password != again.text.toString()) {
                    core.say(core.tr("[!] Kata sandi terlalu pendek atau tidak sama", "[!] Password too short or does not match"), YEL)
                } else {
                    changePassword(enabled, old.text.toString(), password)
                }
            }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
        if (enabled) {
            builder.setNeutralButton(core.tr("MATIKAN", "TURN OFF")) { _, _ -> changePassword(true, old.text.toString(), null) }
        }
        val d = builder.create()
        d.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        activeDialog = d
        d.show()
    }

    private fun changePassword(enabled: Boolean, old: String, new: String?) {
        inBackground({
            val allowed = !enabled || core.checkAppPassword(old)
            if (allowed) core.setAppPassword(new)
            allowed
        }) { ok ->
            val text = when {
                !ok -> core.tr("[!] Kata sandi sekarang salah, atau harus menunggu", "[!] Current password is wrong, or you have to wait")
                new == null -> core.tr("[ok] Kata sandi aplikasi dimatikan", "[ok] App password turned off")
                else -> core.tr("[ok] Kata sandi aplikasi aktif", "[ok] App password enabled")
            }
            core.say(text, if (ok) GREEN else YEL)
        }
    }

    // ---------- BIP-39 recovery phrase ----------

    private fun phraseDialog() {
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(core.tr("Frasa pemulihan (BIP-39)", "Recovery phrase (BIP-39)"))
            .setMessage(
                core.tr("Mengganti identitas: kontak harus menambahkan dan memverifikasi kamu lagi. ", "Replacing your identity: contacts must add and verify you again. ") +
                    core.tr("Identitas lama tidak bisa dikembalikan.", "The old identity cannot be restored.")
            )
            .setPositiveButton(core.tr("BUAT BARU", "CREATE NEW")) { _, _ -> showPhraseDialog(Bip39.generate()) }
            .setNeutralButton(core.tr("PULIHKAN", "RESTORE")) { _, _ -> enterPhraseDialog(null) }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
            .show()
    }

    private fun showPhraseDialog(words: List<String>) {
        dismissDialog()
        val d = AlertDialog.Builder(this)
            .setTitle(core.tr("Catat 12 kata ini di kertas", "Write these 12 words on paper"))
            .setMessage(
                words.mapIndexed { i, w -> "${i + 1}. $w" }.joinToString("\n") +
                    core.tr("\n\nSiapa pun yang tahu kata ini bisa menyamar sebagai kamu.", "\n\nAnyone who knows these words can impersonate you.")
            )
            .setPositiveButton(core.tr("SUDAH DICATAT", "WRITTEN DOWN")) { _, _ -> enterPhraseDialog(words) }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
            .create()
        d.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        activeDialog = d
        d.show()
    }

    // expected is set for a new phrase, which must be typed back before it is used.
    private fun enterPhraseDialog(expected: List<String>?) {
        dismissDialog()
        val input = EditText(this).apply {
            hint = core.tr("12 kata, dipisah spasi", "12 words, separated by spaces")
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        }
        val d = AlertDialog.Builder(this)
            .setTitle(if (expected == null) core.tr("Pulihkan identitas", "Restore identity") else core.tr("Ketik ulang 12 kata", "Retype the 12 words"))
            .setView(input)
            .setPositiveButton("OK") { _, _ ->
                val words = Bip39.parse(input.text.toString())
                input.text.clear()
                if (!Bip39.isValid(words) || (expected != null && words != expected)) {
                    core.say(core.tr("[!] Frasa salah, identitas tidak diubah", "[!] Wrong phrase, identity not changed"), YEL)
                } else if (!core.useRecoveryPhrase(words)) {
                    core.say(core.tr("[!] Identitas gagal disimpan", "[!] Could not save the identity"), YEL)
                } else {
                    restartForNewIdentity()
                }
            }
            .setNegativeButton(core.tr("BATAL", "CANCEL"), null)
            .create()
        d.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        activeDialog = d
        d.show()
    }

    // The keys are loaded once per process, so the process has to end.
    private fun restartForNewIdentity() {
        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(core.tr("Identitas diganti", "Identity replaced"))
            .setMessage(core.tr("Aplikasi akan ditutup. Buka lagi.", "The app will close. Open it again."))
            .setCancelable(false)
            .setPositiveButton(core.tr("TUTUP", "CLOSE")) { _, _ ->
                stopService(Intent(this, MeshService::class.java))
                finishAffinity()
                android.os.Process.killProcess(android.os.Process.myPid())
            }
            .show()
    }

    private fun cancelSendGuard() {
        sendGuardRunnable?.let { mainHandler.removeCallbacks(it) }
        sendGuardRunnable = null
    }

    private fun setSendingState(active: Boolean) {
        sending = active
        if (::sendTv.isInitialized) {
            sendTv.isEnabled = !active
            sendTv.alpha = if (active) 0.45f else 1f
        }
    }

    fun send() {
        if (locked || sending) return
        val t = msg.text.toString().trim().take(MAX_MSG_LEN)
        if (t.isEmpty()) {
            core.say(I18n.needInput(core.lang), YEL)
            return
        }
        val tk = selectedKey()
        setSendingState(true)

        cancelSendGuard()
        val guard = Runnable {
            if (sending) {
                setSendingState(false)
            }
        }
        sendGuardRunnable = guard
        mainHandler.postDelayed(guard, SEND_GUARD_MS)

        core.send(t, tk) {
            cancelSendGuard()
            runOnUiThread {
                setSendingState(false)
                if (!isFinishing && !isDestroyed) {
                    msg.text.clear()
                    msg.requestFocus()
                }
            }
        }
    }
}
