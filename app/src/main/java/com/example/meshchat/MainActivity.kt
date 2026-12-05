package com.example.meshchat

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
import android.widget.CheckBox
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
    lateinit var groupBadge: TextView
    lateinit var scroll: ScrollView
    lateinit var chatBox: LinearLayout
    lateinit var inputBar: LinearLayout
    lateinit var msg: EditText
    lateinit var sendTv: TextView

    private var activeDialog: AlertDialog? = null
    private var clearClipRunnable: Runnable? = null
    private var spinKeys: List<String> = emptyList()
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
        private const val REQ_PHOTO = 2002
        private const val AVATAR_PX = 256
        private const val MAX_BUBBLES = 300
        private const val MAX_MSG_LEN = 2000
        private const val MAX_GROUP_NAME_LEN = 32
        private const val NEAR_BOTTOM_DP = 80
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

    fun lockRequired(): Boolean = core.appLock && deviceSecure()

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
            .setPositiveButton("SETTINGS") { _, _ -> openAppSettings() }
            .setNegativeButton("CLOSE", null)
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
    }

    fun requestUnlock() {
        if (authing || isFinishing || isDestroyed) return
        if (!lockRequired()) {
            unlockNow()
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
        }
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
        } catch (e: Exception) {
            core.say("[!] service: ${e.message}", YEL)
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

    fun accentBg(bar: Int, fill: Int, r: Int): LayerDrawable {
        val ld = LayerDrawable(
            arrayOf(
                roundBg(bar, r, r, r, r),
                roundBg(fill, 0, r, r, 0)
            )
        )
        ld.setLayerInset(1, dp(3), 0, 0, 0)
        return ld
    }

    fun applyTheme() {
        val t = theme()
        rootView.setBackgroundColor(t.bgc)
        scroll.setBackgroundColor(t.bgc)
        headerBar.setBackgroundColor(t.hd)
        targetBar.setBackgroundColor(t.hd)
        logoIv.setColorFilter(t.hdt)
        titleTv.setTextColor(t.hdt)
        subTv.setTextColor(t.sub)
        menuTv.setTextColor(t.hdt)
        groupBadge.setTextColor(t.hdt)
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
        } catch (e: Exception) {
            core.say("[!] photo: ${e.message}", YEL)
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

        val radius = if (core.roundBubbles) 18 else 8
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = if (out) roundBg(t.outB, radius, radius, radius, radius) else accentBg(t.acc, t.inB, radius)
            setPadding(dp(if (out) 12 else 15), dp(8), dp(12), dp(8))
        }

        if (!out && item.who.isNotEmpty()) {
            box.addView(TextView(this).apply {
                text = item.who
                textSize = 12f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (item.tag == GREEN) t.acc else t.warn)
                maxWidth = maxW
            })
        }

        // Android sizes the bubble (WRAP_CONTENT) up to maxW,
        // then wraps the text with no limit on the number of lines.
        val msgTv = TextView(this).apply {
            text = item.text
            textSize = TEXT_SIZES[core.textSizeIdx].second
            setTextColor(if (out) t.outT else t.inT)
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
        // The box needs an explicit WRAP_CONTENT width. The default in a vertical
        // layout is MATCH_PARENT, which shrank it to the width of the time label
        // and cut the message off after a few characters.
        col.addView(
            box,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { gravity = if (out) Gravity.END else Gravity.START }
        )

        val metaLp = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { gravity = if (out) Gravity.END else Gravity.START }
        if (core.showTime) col.addView(
            TextView(this).apply {
                text = formatStamp(item.ts) + (if (out) " ✓" else "")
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

    private fun showStatus(item: ChatItem) {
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
        // The mesh logo replaces the "MeshChat" text.
        // It is looked up by name at runtime, so the build does not fail
        // if mesh_logo_96.png is missing from res/drawable.
        val logoRes = resources.getIdentifier("mesh_logo_96", "drawable", packageName)
        logoIv = ImageView(this).apply {
            if (logoRes != 0) setImageResource(logoRes)
            scaleType = ImageView.ScaleType.FIT_START
            visibility = if (logoRes != 0) View.VISIBLE else View.GONE
        }
        // Fallback: shown only if the logo is not found
        titleTv = TextView(this).apply {
            text = "MeshChat"
            textSize = 17f
            typeface = Typeface.DEFAULT_BOLD
            maxLines = 1
            visibility = if (logoRes != 0) View.GONE else View.VISIBLE
        }
        subTv = TextView(this).apply {
            textSize = 11f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        col.addView(
            logoIv,
            LinearLayout.LayoutParams(dp(30), dp(30)).apply { bottomMargin = dp(2) }
        )
        col.addView(titleTv)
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

        targetBar = FrameLayout(this).apply { setPadding(dp(12), dp(2), dp(12), dp(2)) }
        spin = Spinner(this)
        groupBadge = TextView(this).apply {
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(4), dp(12), dp(4), dp(12))
            isClickable = true
            isFocusable = true
            setOnClickListener { groupDialog() }
        }
        targetBar.addView(spin)
        targetBar.addView(groupBadge)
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
        val sendLp = LinearLayout.LayoutParams(dp(44), dp(44))
        sendLp.leftMargin = dp(8)
        inputBar.addView(sendTv, sendLp)
        root.addView(inputBar)

        setContentView(root)
        switchModeView()
    }

    fun switchModeView() {
        spin.visibility = if (core.groupMode) View.GONE else View.VISIBLE
        groupBadge.visibility = if (core.groupMode) View.VISIBLE else View.GONE
    }

    fun applyTexts() {
        updateStatus()
        val l = core.lang
        subTv.text = I18n.header(l)
        groupBadge.text = I18n.groupSummary(l, core.groupName, core.groupPass.isNotEmpty(), core.groupPlain)
        msg.hint = I18n.msgHint(l)
        sendTv.contentDescription = I18n.sendBtn(l)
        logoIv.contentDescription = "MeshChat"
    }

    // ---------- menu and dialogs ----------

    fun plain(s: String): String = s.removePrefix("[ ").removeSuffix(" ]")

    fun showMenu() {
        if (locked || isFinishing || isDestroyed) return
        val l = core.lang
        val items = arrayOf(
            if (core.groupMode) {
                "${I18n.modeGroup(l)} -> ${I18n.modeContact(l)}"
            } else {
                "${I18n.modeContact(l)} -> ${I18n.modeGroup(l)}"
            },
            plain(I18n.actionBtn(l, core.groupMode)),
            plain(I18n.copyBtn(l)),
            I18n.menuAppearance(l),
            "${I18n.menuLanguage(l)}: ${core.lang.label}",
            plain(I18n.lockBtn(l, core.appLock))
        )

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        core.updateGroupMode(!core.groupMode)
                        applyTexts()
                        switchModeView()
                        if (core.groupMode && !core.groupReady()) groupDialog()
                    }
                    1 -> if (core.groupMode) groupDialog() else verifyDialog()
                    2 -> copyLast()
                    3 -> appearanceDialog()
                    4 -> langDialog()
                    5 -> toggleLock()
                }
            }
            .show()
    }

    // All chat appearance settings on one screen, with a live preview.
    fun appearanceDialog(scrollY: Int = 0) {
        if (locked || isFinishing || isDestroyed) return
        val l = core.lang
        val t = theme()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(8))
        }
        val scroller = ScrollView(this).apply { addView(box) }

        // Applies a change and redraws this screen at the same scroll position.
        fun changed(action: () -> Unit) {
            val y = scroller.scrollY
            action()
            dismissDialog()
            applyTheme()
            appearanceDialog(y)
        }

        fun section(title: String) {
            box.addView(TextView(this).apply {
                text = title
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setPadding(0, dp(14), 0, dp(6))
            })
        }

        fun newRow(): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }.also { box.addView(it) }

        fun chip(row: LinearLayout, label: String, selected: Boolean, action: () -> Unit) {
            val chipView = TextView(this).apply {
                text = label
                textSize = 13f
                gravity = Gravity.CENTER
                setPadding(dp(4), dp(10), dp(4), dp(10))
                setTextColor(if (selected) t.accT else t.inT)
                background = roundBg(if (selected) t.acc else t.field, 10, 10, 10, 10)
                setOnClickListener { action() }
            }
            val lp = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)
            lp.setMargins(dp(3), 0, dp(3), 0)
            row.addView(chipView, lp)
        }

        section(I18n.preview(l))
        box.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundBg(t.bgc, 10, 10, 10, 10)
            setPadding(dp(10), dp(6), dp(10), dp(6))
            addView(bubbleView(ChatItem(kind = 1, who = "MeshChat", text = I18n.sampleIn(l))))
            addView(bubbleView(ChatItem(kind = 2, who = "", text = I18n.sampleOut(l))))
        })

        section(I18n.textSize(l))
        newRow().let { row ->
            TEXT_SIZES.forEachIndexed { i, (label, _) ->
                chip(row, label, i == core.textSizeIdx) { changed { core.setChatStyle(sizeIdx = i) } }
            }
        }

        section(I18n.bubbleShape(l))
        newRow().let { row ->
            chip(row, I18n.shapeFlat(l), !core.roundBubbles) { changed { core.setChatStyle(round = false) } }
            chip(row, I18n.shapeRound(l), core.roundBubbles) { changed { core.setChatStyle(round = true) } }
        }

        section(I18n.timeLabel(l))
        newRow().let { row ->
            chip(row, I18n.show(l), core.showTime) { changed { core.setChatStyle(time = true) } }
            chip(row, I18n.hide(l), !core.showTime) { changed { core.setChatStyle(time = false) } }
        }

        section(I18n.menuTheme(l))
        newRow().let { row ->
            THEMES.forEachIndexed { i, theme ->
                chip(row, theme.name, i == core.themeIdx) { changed { core.setTheme(i) } }
            }
        }

        section(I18n.accentColor(l))
        newRow().let { row ->
            ACCENTS.forEachIndexed { i, (_, c) ->
                val dot = View(this).apply {
                    background = ovalBg(c).apply {
                        if (i == core.accentIdx) setStroke(dp(3), t.tm)
                    }
                    contentDescription = ACCENTS[i].first
                    setOnClickListener { changed { core.setAccent(i) } }
                }
                // Equal-width cells keep all colors visible on narrow screens.
                val cell = FrameLayout(this).apply {
                    addView(dot, FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER))
                }
                row.addView(cell, LinearLayout.LayoutParams(0, dp(40), 1f))
            }
        }
        newRow().let { row ->
            chip(row, I18n.defaultChip(l), core.accentIdx !in ACCENTS.indices) { changed { core.setAccent(-1) } }
        }

        section(I18n.photo(l))
        newRow().let { row ->
            chip(row, I18n.change(l), false) {
                dismissDialog()
                pickPhoto()
            }
            chip(row, I18n.remove(l), false) { changed { removeAvatar() } }
        }

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(I18n.menuAppearance(l))
            .setView(scroller)
            .setPositiveButton("OK", null)
            .setNeutralButton(I18n.reset(l)) { _, _ ->
                core.setChatStyle(DEFAULT_TEXT_SIZE, round = false, time = true)
                core.setTheme(0)
                core.setAccent(-1)
                applyTheme()
                appearanceDialog()
            }
            .show()
        scroller.post { scroller.scrollTo(0, scrollY) }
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
                refreshContacts()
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
        // Keep the selection by key, never by position: the list can change.
        val previous = selectedKey()
        val keys = synchronized(core.contacts) { core.contacts.keys.toList() }
        spinKeys = keys
        val names = listOf(I18n.pickContact(core.lang)) + keys.map { core.label(it) }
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
        // Position 0 is the placeholder; it is used if the selected contact is gone.
        spin.setSelection(keys.indexOf(previous) + 1)
    }

    // The list shown on screen, not the live contact map, defines the positions.
    fun selectedKey(): String? = spinKeys.getOrNull(spin.selectedItemPosition - 1)

    fun verifyDialog() {
        if (locked || isFinishing || isDestroyed) return
        val k = selectedKey()
        if (k == null) {
            core.say(I18n.needInput(core.lang), YEL)
            return
        }
        val nm = synchronized(core.contacts) { core.contacts[k] } ?: "?"
        val ok = synchronized(core.verified) { k in core.verified }
        val me = core.identityOrNull() ?: return

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(displayName(nm))
            .setMessage(
                "${I18n.contactFingerprint(core.lang)}:\n${fingerprint(k)}\n\n" +
                    "${I18n.myFingerprint(core.lang)}:\n${fingerprint(b64(me.pubDer))}\n\n" +
                    I18n.verifiedTag(core.lang, ok)
            )
            .setPositiveButton(if (ok) "UNVERIFY" else "VERIFY ✓") { _, _ ->
                core.setVerified(k, !ok)
                refreshContacts()
            }
            .setNegativeButton("CLOSE", null)
            .show()
    }

    fun groupDialog() {
        if (locked || isFinishing || isDestroyed) return
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(12), dp(20), dp(6))
        }
        val nameInp = EditText(this).apply {
            setText(core.groupName.take(MAX_GROUP_NAME_LEN))
            filters = arrayOf(InputFilter.LengthFilter(MAX_GROUP_NAME_LEN))
            hint = "Group name"
        }
        val passInp = EditText(this).apply {
            hint = if (core.groupPass.isNotEmpty()) {
                "New passphrase (leave blank to keep current)"
            } else {
                "Group passphrase (min $MIN_GROUP_PASS chars)"
            }
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val plainBox = CheckBox(this).apply {
            text = I18n.noEncryption(core.lang)
            isChecked = core.groupPlain
        }
        box.addView(nameInp)
        box.addView(passInp)
        box.addView(plainBox)

        dismissDialog()
        activeDialog = AlertDialog.Builder(this)
            .setTitle(I18n.modeGroup(core.lang))
            .setView(box)
            .setPositiveButton("OK") { _, _ ->
                val rawName = nameInp.text.toString().take(MAX_GROUP_NAME_LEN)
                val nn = cleanName(rawName).ifEmpty { "mesh-room" }
                val enteredPass = passInp.text.toString()
                // A blank field keeps the current passphrase only for the same room.
                val finalPass = if (enteredPass.isEmpty() && nn == core.groupName) {
                    core.groupPass
                } else {
                    enteredPass
                }
                passInp.text.clear()
                if (core.setGroup(nn, finalPass, plainBox.isChecked)) {
                    applyTexts()
                }
            }
            .setNegativeButton("CANCEL") { _, _ ->
                passInp.text.clear()
            }
            .show()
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
        val tk = if (core.groupMode) null else selectedKey()
        setSendingState(true)

        // send() always calls back, so the button is re-enabled there.
        core.send(t, tk) { queued ->
            runOnUiThread {
                setSendingState(false)
                // Keep the text if sending failed or the user has since edited it.
                if (queued && !isFinishing && !isDestroyed && msg.text.toString().trim() == t) {
                    msg.text.clear()
                    msg.requestFocus()
                }
            }
        }
    }
}
