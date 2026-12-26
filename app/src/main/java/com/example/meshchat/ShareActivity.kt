package com.example.meshchat

import android.app.Activity
import android.content.Intent
import android.os.Bundle

// Receives text shared from another app. It only hands the text to MainActivity,
// which opens it after the app is unlocked.
class ShareActivity : Activity() {
    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        val text = intent?.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        if (intent?.action == Intent.ACTION_SEND && text != null) {
            Core.get(applicationContext).pendingShare = text
            startActivity(
                Intent(this, MainActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
            )
        }
        finish()
    }
}
