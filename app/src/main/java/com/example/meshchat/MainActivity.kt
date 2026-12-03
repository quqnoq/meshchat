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
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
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
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.FrameLayout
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
    lateinit var titleTv: TextView
    lateinit var subTv: TextView
    lateinit var menuTv: TextView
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
    private var sendGuardRunnable: Runnable? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    var locked = false
    var authing = false
    var sending = false
    var serviceStarted = false
    var permAskedThisSession = false
    var leftAt = 0L

    val timeFmt = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())

    companion object {
        private const val KEY_DRAFT_MSG = "draft_msg"
        private const val KEY_LOCKED = "locked"
        private const val KEY_LEFT_AT = "left_at"
        private const val KEY_PERM_ASKED = "perm_asked"
        private const val REQ_PERMS = 1
        private const val MAX_BUBBLES = 300
        private const val MAX_MSG_LEN = 2000
        private const val MAX_GROUP_NAME_LEN = 32
        private const val NEAR_BOTTOM_DP = 80
        private const val SEND_GUARD_MS = 4000L
        private const val CLIP_CLEAR_MS = 30_000L
    }

    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        core = Core.get(applicationContext)
        core.ui = this

        ui()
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
            window.addFlags(WindowManager.LayoutParams.FLAG_
