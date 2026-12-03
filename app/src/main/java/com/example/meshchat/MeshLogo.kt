package com.example.meshchat

import android.content.Context
import android.widget.ImageView
import android.widget.LinearLayout

fun createMeshLogo(context: Context, sizePx: Int = 120): ImageView {
    return ImageView(context).apply {
        setImageResource(R.drawable.mesh_logo_96)
        layoutParams = LinearLayout.LayoutParams(sizePx, sizePx)
    }
}
