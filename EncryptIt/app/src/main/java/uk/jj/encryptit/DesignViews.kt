// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.*
import android.view.View
import android.view.animation.DecelerateInterpolator

/** Consistent 24-unit line icons; no font-dependent symbols. */
@SuppressLint("ViewConstructor") // This view is constructed in Kotlin, not inflated from XML.
class GlyphView(context:Context,private val kind:String,private val tint:Int):View(context){
    private val p=Paint(Paint.ANTI_ALIAS_FLAG).apply{color=tint;style=Paint.Style.STROKE;strokeWidth=1.9f;strokeCap=Paint.Cap.ROUND;strokeJoin=Paint.Join.ROUND}
    private val linePath=Path()
    init{importantForAccessibility=IMPORTANT_FOR_ACCESSIBILITY_NO}
    override fun onDraw(c:Canvas){super.onDraw(c);val unit=minOf(width,height)*.58f/24f;c.save();c.translate((width-24*unit)/2,(height-24*unit)/2);c.scale(unit,unit)
        fun path(vararg coordinates:Float){linePath.reset();linePath.moveTo(coordinates[0],coordinates[1]);for(i in 2 until coordinates.size step 2)linePath.lineTo(coordinates[i],coordinates[i+1]);c.drawPath(linePath,p)}
        fun round(l:Float,t:Float,r:Float,b:Float,rad:Float=2f){c.drawRoundRect(l,t,r,b,rad,rad,p)}
        when(kind){
            "⌂","home"->{path(3f,11f,12f,3f,21f,11f);path(5f,10f,5f,21f,10f,21f,10f,15f,14f,15f,14f,21f,19f,21f,19f,10f)}
            "▤","▧","files"->{round(5f,3f,19f,21f);path(9f,8f,15f,8f);path(9f,12f,15f,12f);path(9f,16f,13f,16f)}
            "▣","◈","lock"->{round(5f,10f,19f,21f);c.drawArc(8f,3f,16f,14f,180f,180f,false,p);path(8f,9f,8f,12f);path(16f,9f,16f,12f);c.drawCircle(12f,15f,1f,p);path(12f,16f,12f,18f)}
            "▱","storage"->{round(3f,5f,21f,19f,3f);path(3f,14f,21f,14f);c.drawCircle(17.5f,16.5f,.7f,p);c.drawCircle(14.5f,16.5f,.7f,p)}
            "✦","tools"->{path(4f,19f,14f,9f);path(8f,21f,18f,11f);path(13f,6f,17f,2f,18f,6f,22f,7f,18f,11f);path(4f,3f,4f,7f);path(2f,5f,6f,5f)}
            "✓"->{c.drawCircle(12f,12f,9f,p);path(7f,12f,10.5f,15.5f,17f,9f)}
            "#"->{path(9f,3f,6f,21f);path(18f,3f,15f,21f);path(3f,9f,21f,9f);path(3f,15f,21f,15f)}
            "↗"->{path(7f,17f,19f,5f,12f,5f);path(19f,5f,19f,12f);path(15f,21f,3f,21f,3f,9f,9f,9f)}
            "◷"->{c.drawCircle(12f,12f,9f,p);path(12f,6f,12f,12f,16f,15f)}
            "◐"->{c.drawCircle(12f,12f,8f,p);p.style=Paint.Style.FILL;c.drawArc(4f,4f,20f,20f,-90f,180f,true,p);p.style=Paint.Style.STROKE}
            "●"->{c.drawCircle(12f,12f,7f,p);c.drawCircle(12f,12f,3f,p)}
            "↕"->{path(7f,18f,7f,6f,3f,10f);path(7f,6f,11f,10f);path(17f,6f,17f,18f,13f,14f);path(17f,18f,21f,14f)}
            "settings"->{c.drawCircle(12f,12f,4f,p);c.drawCircle(12f,12f,8f,p);for(i in 0..7){val a=i*Math.PI/4;path(12f+(8*kotlin.math.cos(a)).toFloat(),12f+(8*kotlin.math.sin(a)).toFloat(),12f+(11*kotlin.math.cos(a)).toFloat(),12f+(11*kotlin.math.sin(a)).toFloat())}}
            else->{c.drawCircle(12f,12f,9f,p);c.drawArc(8f,6f,16f,13f,185f,190f,false,p);path(12f,13f,12f,15f);c.drawCircle(12f,18f,.6f,p)}
        };c.restore()
    }
}

/** Opening brand mark with orbit rings and a closing lock. */
@SuppressLint("ViewConstructor") // The opening mark is constructed programmatically.
class SplashMark(context:Context,private val tint:Int,private val foreground:Int,private val reduced:Boolean):View(context){
    private var phase=if(reduced)1f else 0f
    private val p=Paint(Paint.ANTI_ALIAS_FLAG)
    private val shield=Path().apply{moveTo(100f,39f);lineTo(153f,57f);lineTo(153f,105f);cubicTo(153f,136f,129f,155f,100f,168f);cubicTo(71f,155f,47f,136f,47f,105f);lineTo(47f,57f);close()}
    private var animation:ValueAnimator?=null
    init{importantForAccessibility=IMPORTANT_FOR_ACCESSIBILITY_NO}
    override fun onAttachedToWindow(){super.onAttachedToWindow();if(!reduced){animation=ValueAnimator.ofFloat(0f,1f).apply{duration=1450;interpolator=DecelerateInterpolator();addUpdateListener{phase=it.animatedValue as Float;invalidate()};start()}}}
    override fun onDetachedFromWindow(){animation?.cancel();super.onDetachedFromWindow()}
    override fun onDraw(c:Canvas){super.onDraw(c);val u=minOf(width,height)/200f;c.save();c.translate((width-200*u)/2,(height-200*u)/2);c.scale(u,u)
        p.style=Paint.Style.STROKE;p.strokeWidth=1.6f;p.color=tint;p.alpha=48;c.drawCircle(100f,100f,91f,p);c.drawCircle(100f,100f,78f,p);c.drawCircle(100f,100f,65f,p)
        p.strokeCap=Paint.Cap.ROUND;p.strokeWidth=3f;p.alpha=220;c.drawArc(9f,9f,191f,191f,phase*300-90,85f,false,p);p.alpha=130;c.drawArc(22f,22f,178f,178f,180-phase*260,115f,false,p)
        p.style=Paint.Style.FILL;p.color=tint;p.alpha=40;c.drawPath(shield,p);p.style=Paint.Style.STROKE;p.alpha=255;p.strokeWidth=3f;c.drawPath(shield,p)
        val close=(phase*1.6f).coerceIn(0f,1f);p.strokeWidth=6f;p.color=foreground;p.alpha=255;c.drawArc(82f,65f,118f,108f,180f,180f*close,false,p);c.drawLine(82f,86f,82f,104f,p);if(close>.9f)c.drawLine(118f,86f,118f,104f,p)
        p.style=Paint.Style.FILL;p.color=tint;p.alpha=255;c.drawRoundRect(72f,99f,128f,137f,9f,9f,p);p.color=Color.rgb(6,40,45);c.drawCircle(100f,113f,5f,p);c.drawRoundRect(98f,115f,102f,125f,1f,1f,p);c.restore()
    }
}
