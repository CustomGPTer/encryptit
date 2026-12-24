// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.*
import android.text.*
import android.text.method.PasswordTransformationMethod
import android.view.*
import android.view.animation.DecelerateInterpolator
import android.widget.*
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("preferences", MODE_PRIVATE) }
    private var page = 0
    private lateinit var root: LinearLayout
    private lateinit var body: LinearLayout
    private var statusTitle: TextView? = null
    private var statusText: TextView? = null
    private var statusProgress: ProgressBar? = null
    private var statusCancel: TextView? = null
    private var lastCompleted = 0L
    /** A job waiting for the user to unlock. Its passwords are cleared if they do not. */
    private var heldRequest: TaskRequest? = null
    /** What to carry on with after unlocking, such as files chosen while the lock time ran out. */
    private var afterUnlock: (()->Unit)? = null
    /** Set while the folder picker is open over a form. The form stays open until the job starts. */
    private var folderRequest: ((Uri)->Unit)? = null
    private var busyDialog: ProgressDialog? = null
    private var shareHandled = false
    private var shareReading = false
    private var guideShown: Pair<OriginalsGuide,Int>? = null
    private var pickerMode = Mode.ENCRYPT
    private var pendingExport: File? = null
    private val sensitiveDialogs=mutableListOf<AlertDialog>()
    /** The bundled font is a variable font, so its weight has to be set on the font itself. */
    private fun manrope(weight:Int):Typeface=Typeface.CustomFallbackBuilder(android.graphics.fonts.FontFamily.Builder(android.graphics.fonts.Font.Builder(resources,R.font.manrope).setWeight(weight).setFontVariationSettings("'wght' $weight").build()).build()).build()
    private val manropeBold by lazy { manrope(650) }
    private val manropeRegular by lazy { manrope(450) }
    private fun font(bold:Boolean)=if(bold)manropeBold else manropeRegular
    private fun reducedMotion()=prefs.getBoolean("reducedMotion",false)||!android.animation.ValueAnimator.areAnimatorsEnabled()
    private fun protect(dialog:AlertDialog,clear:()->Unit={}){sensitiveDialogs.add(dialog);dialog.setOnDismissListener{clear();sensitiveDialogs.remove(dialog)};dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)}
    private fun clearSensitive(){sensitiveDialogs.toList().forEach{it.dismiss()};sensitiveDialogs.clear()}
    private var screenLocked = false
    private var openingFinished = false
    private var backgroundAt = 0L
    private val handler = Handler(Looper.getMainLooper())
    private val rng = SecureRandom()
    private var bg = Color.rgb(8,11,21)
    private var card = Color.rgb(16,24,41)
    private var bar = Color.rgb(11,20,34)
    private var outline = Color.rgb(35,49,69)
    private var text = Color.rgb(235,243,252)
    private var muted = Color.rgb(151,170,191)
    private var accent = Color.rgb(0,218,202)
    private var soft = Color.rgb(4,49,57)
    private var isDark = true
    private val refresh = object : Runnable { override fun run() { updateStatus(); handler.postDelayed(this,450) } }
    private fun dp(v: Float) = (v * resources.displayMetrics.density + .5f).toInt()
    private fun dp(v: Int)= dp(v.toFloat())
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        page=state?.getInt("page")?:0
        shareHandled=state?.getBoolean("shareHandled")?:(intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY!=0)
        pickerMode=state?.getString("pickerMode")?.let { runCatching{Mode.valueOf(it)}.getOrNull() } ?: Mode.ENCRYPT
        preferred=state?.getString("preferredFormat")?.let { runCatching{Format.valueOf(it)}.getOrNull() } ?: defaultFormat()
        theme()
        applyScreenPrivacy()
        if(Jobs.beginMaintenance()) { val ctx=applicationContext;Thread {
            try {
                var clean=true
                for(folder in listOf(LocalFiles.workRoot(ctx),LocalFiles.oldWorkRoot(ctx)))folder.listFiles()?.forEach { if(!LocalFiles.cleanPrivateTree(it))clean=false }
                LocalFiles.vault(ctx).listFiles()?.filter{it.name.startsWith(".pending-")&&it.isFile}?.forEach{if(!it.delete())clean=false}
                Jobs.cleanupWarning=!clean
                val saved=ctx.getSharedPreferences("preferences",MODE_PRIVATE)
                saved.getString("unfinishedJob",null)?.let{job->
                    saved.edit().remove("unfinishedJob").commit();Jobs.interrupted=job
                    Jobs.state=JobState(false,"Last job was interrupted","EncryptIt was closed before the last $job finished. Original files are unchanged.",completedAt=System.currentTimeMillis())
                }
            } catch(_:Exception){Jobs.cleanupWarning=true} finally {Jobs.maintenance=false}
        }.start() }
        noteConfiguration()
        if (prefs.getBoolean("opening",true) && state == null) splash() else finishOpening()
    }
    private var cleanupNoticeShown=false
    private fun showNotices(){
        if(screenLocked||isFinishing||isDestroyed||!hasWindowFocus())return
        Jobs.interrupted?.let{job->Jobs.interrupted=null;message("Last job was interrupted","EncryptIt was closed before the last $job finished. Original files are unchanged.\n\nCheck Storage and any folder you chose before trying again. A file or folder ending in \".part\" is incomplete and can be deleted.");return}
        if(Jobs.cleanupWarning&&!cleanupNoticeShown){cleanupNoticeShown=true;message("Temporary cleanup incomplete","Some app-private temporary data could not be removed. Restart EncryptIt to retry cleanup. Do not clear app data unless your encrypted vault has been backed up.");return}
        // Opens once when the job ends, and again after a copy has passed its test.
        Jobs.guide?.let{val now=it to it.tested.size;if(guideShown!=now&&!Jobs.state.running){guideShown=now;originalsGuide()}}
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); shareHandled=false; if(openingFinished&&!screenLocked)consumeIntent() }
    override fun onDestroy() { handler.removeCallbacksAndMessages(null); heldRequest?.wipePasswords(); clearSensitive(); busyDialog?.dismiss(); super.onDestroy() }
    override fun onSaveInstanceState(state:Bundle){state.putString("pickerMode",pickerMode.name);state.putString("preferredFormat",preferred.name);state.putInt("page",page);state.putBoolean("shareHandled",shareHandled);super.onSaveInstanceState(state)}
    // Dark mode, text size and display changes redraw the page but leave an open form alone.
    private var drawnFor=Triple(0,0f,0)
    private fun noteConfiguration():Boolean {val c=resources.configuration;val now=Triple(c.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK,c.fontScale,c.densityDpi);return (now!=drawnFor).also{drawnFor=now}}
    override fun onConfigurationChanged(newConfig:android.content.res.Configuration){super.onConfigurationChanged(newConfig);if(noteConfiguration()&&openingFinished){theme();if(screenLocked)drawLocked()else render()}}
    private fun applyScreenPrivacy(){if(prefs.getBoolean("protectScreens",false)||prefs.getBoolean("lock",false))window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)}
    private fun requiresReauthentication()=prefs.getBoolean("lock",false)&&(screenLocked||(backgroundAt>0&&SystemClock.elapsedRealtime()-backgroundAt>30000))
    override fun onStart() { super.onStart();handler.removeCallbacks(refresh);handler.post(refresh) }
    override fun onStop() { backgroundAt=SystemClock.elapsedRealtime();handler.removeCallbacks(refresh);super.onStop() }
    // The lock screen closes every open dialog, so nothing has to be closed before the lock takes effect.
    override fun onResume() { super.onResume();val expired=requiresReauthentication()&&!screenLocked;backgroundAt=0L;if(expired&&openingFinished)lockApp() }
    /** Runs now, or straight after unlocking if the lock has taken effect or is about to in onResume. */
    private fun whenUnlocked(action:()->Unit){if(screenLocked||requiresReauthentication())afterUnlock=action else action()}
    private fun unlocked(){screenLocked=false;backgroundAt=0L;render();busyDialog?.show();val next=afterUnlock;afterUnlock=null;if(next!=null)next()else consumeIntent()}
    private fun unlockRefused(){if(afterUnlock==null)return;afterUnlock=null;heldRequest?.wipePasswords();heldRequest=null;Toast.makeText(this,"Not unlocked, so your last choice was cleared.",Toast.LENGTH_LONG).show()}
    private fun theme() {
        val choice=prefs.getString("theme","Dark")
        isDark=choice=="Dark" || (choice=="Match phone" && resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK == android.content.res.Configuration.UI_MODE_NIGHT_YES)
        if(isDark){ bg=Color.rgb(8,11,21); card=Color.rgb(16,24,41); bar=Color.rgb(11,20,34); outline=Color.rgb(35,49,69); text=Color.rgb(235,243,252); muted=Color.rgb(151,170,191) }
        else { bg=Color.rgb(242,247,250); card=Color.WHITE; bar=Color.WHITE; outline=Color.rgb(209,224,232); text=Color.rgb(23,36,50); muted=Color.rgb(83,106,124) }
        accent=when(prefs.getString("accent","Turquoise")){"Blue"->if(isDark)Color.rgb(76,174,255)else Color.rgb(0,91,170); "Violet"->if(isDark)Color.rgb(178,146,255)else Color.rgb(95,54,156); "Amber"->if(isDark)Color.rgb(255,184,65)else Color.rgb(141,83,0); else->if(isDark) Color.rgb(0,218,202) else Color.rgb(0,112,103)}
        soft=if(isDark) Color.argb(33,Color.red(accent),Color.green(accent),Color.blue(accent)) else Color.argb(25,Color.red(accent),Color.green(accent),Color.blue(accent))
        window.statusBarColor=bg; window.navigationBarColor=bar
        window.decorView.systemUiVisibility=if(isDark) 0 else View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
    }
    private fun shape(color: Int, radius: Int=20, stroke: Int?=null): GradientDrawable = GradientDrawable().apply { setColor(color); cornerRadius=dp(radius).toFloat(); if(stroke!=null) setStroke(dp(1),stroke) }
    private fun gradient(a: Int,b:Int,r:Int=24)=GradientDrawable(GradientDrawable.Orientation.TL_BR,intArrayOf(a,b)).apply { cornerRadius=dp(r).toFloat() }
    private fun label(value:String,size:Float=16f,color:Int=text,bold:Boolean=false):TextView=TextView(this).apply { this.text=value; textSize=size; setTextColor(color); typeface=font(bold); includeFontPadding=false; setLineSpacing(dp(3).toFloat(),1f) }
    /** Text that has to fit a fixed space grows with the phone's text size only up to [most]. */
    private fun TextView.capText(size:Float,most:Float)=apply{setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX,size*resources.displayMetrics.density*minOf(resources.configuration.fontScale,most))}
    /** Press and focus feedback, and how a screen reader names the control. */
    private fun <T:View> T.tappable(radius:Int,role:Class<*>?=android.widget.Button::class.java,checked:(()->Boolean)?=null):T=apply{
        isClickable=true;isFocusable=true
        foreground=android.graphics.drawable.RippleDrawable(ColorStateList.valueOf(Color.argb(56,Color.red(accent),Color.green(accent),Color.blue(accent))),null,shape(Color.WHITE,radius))
        accessibilityDelegate=object:View.AccessibilityDelegate(){override fun onInitializeAccessibilityNodeInfo(host:View,info:android.view.accessibility.AccessibilityNodeInfo){super.onInitializeAccessibilityNodeInfo(host,info);role?.let{info.className=it.name};checked?.let{info.isCheckable=true;info.isChecked=it()}}}
    }
    private fun vertical()=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL }
    private fun horizontal()=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL; gravity=Gravity.CENTER_VERTICAL }
    private fun gap(parent:LinearLayout, height:Int=12) { parent.addView(View(this),LinearLayout.LayoutParams(1,dp(height))) }
    private fun add(parent:LinearLayout,child:View,height:Int=-2,margin:Int=0) { parent.addView(child,LinearLayout.LayoutParams(-1,if(height<0)height else dp(height)).apply { topMargin=dp(margin) }) }
    private fun roundButton(title:String,primary:Boolean=true,action:()->Unit):TextView=label(title,15f,if(primary && isDark) Color.rgb(2,28,31) else if(primary) Color.WHITE else accent,true).apply { gravity=Gravity.CENTER; setPadding(dp(16),dp(13),dp(16),dp(13)); minHeight=dp(48); background=shape(if(primary) accent else soft,24, if(primary)null else outline); tappable(24); setOnClickListener{action()} }
    private fun cardBox(parent:LinearLayout):LinearLayout=vertical().also { it.setPadding(dp(18),dp(18),dp(18),dp(18)); it.background=shape(card,24,outline); add(parent,it,margin=12) }
    private fun row(parent:LinearLayout,icon:String,title:String,subtitle:String,action:()->Unit) {
        val box=horizontal(); box.setPadding(dp(16),dp(17),dp(16),dp(17)); box.background=shape(card,22,outline); box.contentDescription="$title. $subtitle"; add(parent,box,margin=10)
        val iconText=GlyphView(this,icon,accent).apply{background=shape(soft,16)}
        box.addView(iconText,LinearLayout.LayoutParams(dp(48),dp(48)))
        val labels=vertical(); labels.setPadding(dp(14),0,dp(10),0); labels.addView(label(title,17f,text,true)); gap(labels,5); labels.addView(label(subtitle,13f,muted)); box.addView(labels,LinearLayout.LayoutParams(0,-2,1f)); box.addView(label("›",30f,muted)); box.tappable(22); box.setOnClickListener{action()}
    }
    private fun heading(title:String,subtitle:String="",settings:Boolean=true) {
        val r=horizontal(); val titles=vertical(); titles.addView(label(title,27f,text,true)); if(subtitle.isNotEmpty()){gap(titles,5);titles.addView(label(subtitle,13f,muted))};r.addView(titles,LinearLayout.LayoutParams(0,-2,1f))
        if(settings){ val gear=GlyphView(this,"settings",text).apply { contentDescription="Settings";importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_YES;tappable(24);setOnClickListener{page=5;render()} }; r.addView(gear,LinearLayout.LayoutParams(dp(48),dp(48))) }
        add(body,r); gap(body,14)
    }
    private fun section(title:String){gap(body,20);add(body,label(title.uppercase(Locale.UK),12f,muted,true))}
    private fun splash(){
        val screen=vertical().apply{gravity=Gravity.CENTER; setBackgroundColor(bg)}
        setContentView(screen); val reduced=reducedMotion();val image=SplashMark(this,accent,text,reduced)
        screen.addView(image,LinearLayout.LayoutParams(dp(180),dp(180))); gap(screen,24)
        val name=label("EncryptIt",38f,text,true).apply{gravity=Gravity.CENTER_HORIZONTAL;textAlignment=View.TEXT_ALIGNMENT_CENTER;alpha=if(reduced)1f else 0f;translationY=if(reduced)0f else dp(12).toFloat()};screen.addView(name); gap(screen,9)
        val privacy=label("Privacy by design",15f,accent,true).apply { gravity=Gravity.CENTER_HORIZONTAL;textAlignment=View.TEXT_ALIGNMENT_CENTER;alpha=if(reduced)1f else 0f;letterSpacing=.08f }; screen.addView(privacy)
        if(!reduced){name.animate().alpha(1f).translationY(0f).setStartDelay(400).setDuration(650).start();privacy.animate().alpha(1f).setStartDelay(850).setDuration(450).start()}
        var done=false; val next={if(!done){done=true;finishOpening()}}; screen.setOnClickListener{next()};handler.postDelayed({next()},2000)
    }
    private fun finishOpening(){openingFinished=true;if(prefs.getBoolean("lock",false))lockApp()else{render();consumeIntent()}}
    @Deprecated("Back navigation") override fun onBackPressed(){if(!screenLocked&&page!=0){page=0;render()}else super.onBackPressed()}
    private fun render(){
        if(screenLocked)return // never draw the app over the lock screen
        theme(); statusTitle=null;statusText=null;statusProgress=null;statusCancel=null
        root=vertical().apply { setBackgroundColor(bg); fitsSystemWindows=false }
        setContentView(root)
        val scroll=ScrollView(this).apply { isFillViewport=true; clipToPadding=false; isVerticalScrollBarEnabled=false }
        body=vertical().apply{setPadding(dp(18),dp(20),dp(18),dp(24))};scroll.addView(body,FrameLayout.LayoutParams(-1,-2));root.addView(scroll,LinearLayout.LayoutParams(-1,0,1f))
        when(page){0->home();1->files();2->encrypt();3->storage();4->tools();5->settings();else->home()}
        val nav=horizontal().apply { setBackgroundColor(bar); gravity=Gravity.CENTER;setPadding(0,dp(7),0,dp(5)) }
        val titles=listOf("Home","Files","Encrypt","Storage","Tools");val icons=listOf("home","files","lock","storage","tools")
        for(i in titles.indices){val selected=page==i;val item=vertical().apply{gravity=Gravity.CENTER;tappable(16,null);isSelected=selected;contentDescription=titles[i];setOnClickListener{page=i;render()}}
            val symbol=GlyphView(this,icons[i],if(selected)accent else muted).apply{background=shape(if(selected)soft else bar,22)};item.addView(symbol,LinearLayout.LayoutParams(dp(52),dp(36)));gap(item,4);item.addView(label(titles[i],10.5f,if(selected)accent else muted,selected).apply{gravity=Gravity.CENTER;capText(10.5f,1.3f);maxLines=1;importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_NO});item.minimumHeight=dp(62);nav.addView(item,LinearLayout.LayoutParams(0,-2,1f))}
        root.addView(nav,LinearLayout.LayoutParams(-1,-2))
        root.setOnApplyWindowInsetsListener{v,insets->
            if(Build.VERSION.SDK_INT>=30){
                val area=insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime());v.setPadding(area.left,area.top,area.right,area.bottom)
                nav.visibility=if(insets.isVisible(WindowInsets.Type.ime()))View.GONE else View.VISIBLE
            }else @Suppress("DEPRECATION") v.setPadding(insets.systemWindowInsetLeft,insets.systemWindowInsetTop,insets.systemWindowInsetRight,insets.systemWindowInsetBottom)
            insets
        };root.requestApplyInsets();updateStatus()
    }
    private fun home(){
        heading("EncryptIt","Secure files. Private by design.")
        val hero=vertical().apply { setPadding(dp(22),dp(24),dp(22),dp(24));background=gradient(if(isDark) Color.rgb(4,44,57) else Color.rgb(219,246,242),card,28) };add(body,hero)
        val h=horizontal();val logo=ImageView(this).apply{setImageResource(R.drawable.app_icon)};h.addView(logo,LinearLayout.LayoutParams(dp(64),dp(64)));val heroText=vertical().apply{setPadding(dp(14),0,0,0)};heroText.addView(label("OFFLINE PROTECTION",11f,accent,true));gap(heroText,7);heroText.addView(label("Your privacy,\nyour password",24f,text,true).capText(24f,1.5f));h.addView(heroText,LinearLayout.LayoutParams(0,-2,1f));hero.addView(h)
        gap(hero,17);hero.addView(label("Encrypt files, folders and USB contents. Keep them portable and private, without an account or internet access.",14f,muted));gap(hero,20);add(hero,roundButton("Encrypt files"){pickerMode=Mode.ENCRYPT;pickFiles()});gap(hero,8);add(hero,roundButton("Decrypt an archive",false){pickerMode=Mode.DECRYPT;pickFiles()})
        val stats=horizontal();val vault=LocalFiles.vault(this).listFiles()?.filter{it.isFile&&!it.name.startsWith(".pending-")}?:emptyList();val s1=vertical().apply{setPadding(dp(15),dp(15),dp(15),dp(15));background=shape(soft,19)};s1.addView(label(vault.size.toString(),28f,accent,true));gap(s1,4);s1.addView(label("Encrypted items",12f,muted));stats.addView(s1,LinearLayout.LayoutParams(0,-2,1f));val spacer=View(this);stats.addView(spacer,LinearLayout.LayoutParams(dp(10),1));val s2=vertical().apply{setPadding(dp(15),dp(15),dp(15),dp(15));background=shape(card,19,outline)};s2.addView(label(sizeText(vault.sumOf{it.length()}),22f,text,true));gap(s2,5);s2.addView(label("Private storage",12f,muted));stats.addView(s2,LinearLayout.LayoutParams(0,-2,1f));add(body,stats,margin=14)
        section("Current operation");jobCard(body);Jobs.guide?.let{row(body,"✓","Remove your originals","Steps to check your encrypted copy first"){originalsGuide()}}
        section("Other ways to protect");row(body,"▤","Encrypt a folder","Keep subfolders and original structure"){pickerMode=Mode.ENCRYPT;pickFolder(102)};row(body,"▱","Encrypt from USB or SD card","Choose a folder on a connected drive or card"){storageInfo()};row(body,"✓","Verify an archive","Check its password and detect corruption"){pickerMode=Mode.VERIFY;pickFiles()}
    }
    private fun jobCard(parent:LinearLayout){val box=cardBox(parent);statusTitle=label("Ready",18f,text,true);box.addView(statusTitle);gap(box,8);statusText=label("No operation in progress.",14f,muted);box.addView(statusText);gap(box,12);statusProgress=ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply{max=100;progressTintList=ColorStateList.valueOf(accent);indeterminateTintList=ColorStateList.valueOf(accent)};add(box,statusProgress!!,8);gap(box,10);statusCancel=roundButton("Cancel operation",false){Jobs.stop()};box.addView(statusCancel);updateStatus()}
    private fun TextView.show(value:String){if(text.toString()!=value)text=value}
    private fun updateStatus(){if(!openingFinished)return;showNotices();val s=Jobs.state;statusTitle?.show(s.title);statusText?.show(if(s.detail.isBlank())"No operation in progress." else s.detail);statusProgress?.apply{visibility=if(s.running || s.success) View.VISIBLE else View.GONE;isIndeterminate=s.running && s.percent<0;if(s.percent>=0)progress=s.percent};statusCancel?.visibility=if(s.running) View.VISIBLE else View.GONE;if(s.completedAt>0 && s.completedAt!=lastCompleted){lastCompleted=s.completedAt;if(!screenLocked && (page==0 || page==3))handler.post{if(!screenLocked && (page==0 || page==3))render()}}}
    private fun files(){heading("Files","Choose what EncryptIt can access");row(body,"▤","Select files","Documents, photos, videos and other files"){pickerMode=Mode.ENCRYPT;pickFiles()};row(body,"▧","Select a folder","Protect an entire selected directory"){pickerMode=Mode.ENCRYPT;pickFolder(102)};row(body,"▣","Open an encrypted file","Decrypt a password-protected .age or .7z file"){pickerMode=Mode.DECRYPT;pickFiles()};row(body,"✓","Verify a file","Check an encrypted archive without exporting plaintext"){pickerMode=Mode.VERIFY;pickFiles()};val c=cardBox(body);c.addView(label("Permission by choice",17f,accent,true));gap(c,9);c.addView(label("Android asks you to select specific files and folders. EncryptIt never needs blanket access to your phone.",14f,muted))}
    private fun encrypt(){heading("Encrypt","Choose your protection standard");row(body,"◈","Modern authenticated encryption","age · authenticated encryption and memory-hard scrypt"){pickerMode=Mode.ENCRYPT;pickFiles(Format.AGE)};row(body,"▣","Compatible AES-256 archive","7-Zip · widely supported portable archive"){pickerMode=Mode.ENCRYPT;pickFiles(Format.SEVEN_Z)};row(body,"▧","Encrypt folders","Optional compression, privacy and password verification"){pickerMode=Mode.ENCRYPT;pickFolder(102)};jobCard(body);section("Guidance");row(body,"?","Which format should I use?","Learn about compatibility and security"){formatHelp()}}
    private fun sizeText(bytes:Long):String=when{bytes<0->"Unknown";bytes<1024->"$bytes B";bytes<1024*1024->"%.1f KB".format(Locale.UK,bytes/1024.0);bytes<1024L*1024*1024->"%.1f MB".format(Locale.UK,bytes/(1024.0*1024));else->"%.2f GB".format(Locale.UK,bytes/(1024.0*1024*1024))}
    private fun storage(){
        heading("Storage","Encrypted files stored privately on your phone")
        row(body,"▱","Encrypt from USB or SD card","Choose a folder on a connected drive or card"){storageInfo()};val allRecords=LocalFiles.vault(this).listFiles()?.filter{it.isFile&&!it.name.startsWith(".pending-")}?:emptyList();val sorting=prefs.getString("vaultSort","Newest first")?:"Newest first";val records=when(sorting){"Name A–Z"->allRecords.sortedBy{it.name.lowercase()};"Largest first"->allRecords.sortedByDescending{it.length()};else->allRecords.sortedByDescending{it.lastModified()}};section("Private encrypted storage · ${records.size}");row(body,"↕","Sort encrypted items",sorting){choose("Sort items",arrayOf("Newest first","Name A–Z","Largest first"),sorting){prefs.edit().putString("vaultSort",it).apply();render()}};val filters=activeFilters();row(body,"↕","Filter encrypted items",if(filters.isEmpty())"Format, size and date" else "On: ${filters.joinToString(", ")}"){vaultFilters()}
        val list=vertical();val search=EditText(this).apply{hint="Search encrypted items";setSingleLine(true);typeface=font(false);setTextColor(this@MainActivity.text);setHintTextColor(muted);setPadding(dp(16),dp(12),dp(16),dp(12));background=shape(card,18,outline)};add(body,search,margin=10);add(body,list)
        fun display(query:String,limit:Int=40){list.removeAllViews();val shown=records.filter{it.name.contains(query,true)&&matchesVaultFilter(it)};if(shown.isEmpty()){val c=cardBox(list);if(records.isEmpty()){c.addView(label("No encrypted items yet",18f,text,true));gap(c,7);c.addView(label("Encrypt a file and keep a private copy to see it here.",14f,muted))}else{c.addView(label(if(filters.isEmpty())"No matching items" else "No items match your filter",18f,text,true));gap(c,7);c.addView(label("${records.size} encrypted item${if(records.size==1)" is" else "s are"} stored, but hidden by ${listOfNotNull("your search".takeIf{query.isNotBlank()},"the filter (${filters.joinToString(", ")})".takeIf{filters.isNotEmpty()}).joinToString(" and ")}.",14f,muted));if(filters.isNotEmpty()){gap(c,12);add(c,roundButton("Clear filters",false){clearFilters()})}}};shown.take(limit).forEach{f->row(list,"▣",f.name,"${sizeText(f.length())} · ${if(f.name.endsWith(".7z"))"AES-256 archive" else "age encrypted file"}"){vaultActions(f)}};if(shown.size>limit)add(list,roundButton("Show more (${shown.size-limit} remaining)",false){display(query,limit+40)})}
        display("");search.addTextChangedListener(object:TextWatcher{override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){};override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){display(s?.toString()?:"")};override fun afterTextChanged(s:Editable?){} })
    }
    private val filterKeys=listOf("vaultFormatFilter","vaultSizeFilter","vaultDateFilter")
    private fun activeFilters()=filterKeys.mapNotNull{key->prefs.getString(key,"All")?.takeIf{it!="All"}}
    private fun clearFilters(){prefs.edit().apply{filterKeys.forEach{remove(it)}}.apply();render()}
    private fun matchesVaultFilter(file:File):Boolean {
        val format=prefs.getString("vaultFormatFilter","All")
        val size=prefs.getString("vaultSizeFilter","All")
        val date=prefs.getString("vaultDateFilter","All")
        val matchesFormat=when(format){"age"->file.name.endsWith(".age",true);"7-Zip"->file.name.endsWith(".7z",true);else->true}
        val matchesSize=when(size){"Under 1 MB"->file.length()<1024*1024;"1–100 MB"->file.length() in (1024L*1024)..(100L*1024*1024);"Over 100 MB"->file.length()>100L*1024*1024;else->true}
        val days=when(date){"Last 7 days"->7;"Last 30 days"->30;else->0}
        return matchesFormat&&matchesSize&&(days==0||System.currentTimeMillis()-file.lastModified()<=days*86400000L)
    }
    private fun vaultFilters(){
        alert().setTitle("Filter encrypted items").setItems(arrayOf("Format: ${prefs.getString("vaultFormatFilter","All")}","Size: ${prefs.getString("vaultSizeFilter","All")}","Date: ${prefs.getString("vaultDateFilter","All")}","Clear filters")){_,which->
            val key=when(which){0->"vaultFormatFilter";1->"vaultSizeFilter";else->"vaultDateFilter"}
            if(which==3)clearFilters()
            else{val options=when(which){0->arrayOf("All","age","7-Zip");1->arrayOf("All","Under 1 MB","1–100 MB","Over 100 MB");else->arrayOf("All","Last 7 days","Last 30 days")};choose("Filter ${when(which){0->"format";1->"size";else->"date"}}",options,prefs.getString(key,"All")?:"All"){prefs.edit().putString(key,it).apply();render()}}
        }.setNegativeButton("Close",null).showPrivate()
    }
    private fun vaultActions(file:File){if(Jobs.busy()){message("Please wait","Finish the current operation first.");return};val item=SelectedFile(Uri.fromFile(file),file.name,false,file.length());val actions=arrayOf("Decrypt","Verify password and integrity","Export encrypted file","Share encrypted file","File information","Change encryption password","Delete this private encrypted copy");alert().setTitle(file.name).setItems(actions){_,i->when(i){0->form(listOf(item),Mode.DECRYPT);1->form(listOf(item),Mode.VERIFY);2->exportCopy(file);3->share(file);4->message("Encrypted file", "Name: ${file.name}\nSize: ${sizeText(file.length())}\nFormat: ${if(file.name.endsWith(".7z"))"7-Zip AES" else "age v1"}\nPassword required for decryption.");5->form(listOf(item),Mode.REKEY);6->alert().setTitle("Delete this private encrypted copy?").setMessage("${file.name}\n\nThis removes only this encrypted copy inside EncryptIt. If it is your only backup, the data may be lost permanently. Export a copy first if you need it.").setNegativeButton("Keep",null).setPositiveButton("Delete copy"){_,_->if(Jobs.busy())message("Please wait","Finish the active operation first.")else if(file.isFile&&file.parentFile?.canonicalFile==LocalFiles.vault(this).canonicalFile&&file.delete())render()else message("Could not delete","The selected private copy was not removed.")}.showPrivate()}}.setNegativeButton("Close",null).showPrivate()}
    private fun share(file:File){val uri=Uri.parse("content://uk.jj.encryptit.vault/${Uri.encode(file.name)}");val intent=Intent(Intent.ACTION_SEND).setType(if(file.name.endsWith(".7z"))"application/x-7z-compressed" else "application/age").putExtra(Intent.EXTRA_STREAM,uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);startActivity(Intent.createChooser(intent,"Share encrypted file"))}
    private fun tools(){heading("Tools","Privacy utilities, completely offline");row(body,"✦","Password generator","Generate a random password or passphrase"){generator(null)};row(body,"✓","Password strength","Check a password locally without saving it"){strengthTool()};row(body,"#","File checksum","Calculate a SHA-256 fingerprint for a selected file"){startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).putExtra(Intent.EXTRA_LOCAL_ONLY,true).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),105)};row(body,"✓","Verify encrypted archive","Check password and file integrity"){pickerMode=Mode.VERIFY;pickFiles()};row(body,"↗","Change encryption password","Create a new verified encrypted copy; preserve the original"){pickerMode=Mode.REKEY;pickFiles()};row(body,"◷","Activity history","Optional local history without filenames or passwords"){history()};row(body,"?","Help and limitations","Guidance for passwords, formats and external storage"){help()}}
    private fun settings(){heading("Settings","Control appearance, privacy and behaviour",false);section("Appearance");row(body,"◐","Theme",prefs.getString("theme","Dark")?:"Dark"){choose("Theme",arrayOf("Dark","Light","Match phone"),prefs.getString("theme","Dark")?:"Dark"){prefs.edit().putString("theme",it).apply();render()}};row(body,"●","Accent colour",prefs.getString("accent","Turquoise")?:"Turquoise"){choose("Accent colour",arrayOf("Turquoise","Blue","Violet","Amber"),prefs.getString("accent","Turquoise")?:"Turquoise"){prefs.edit().putString("accent",it).apply();render()}};toggle("Opening animation","Show the two-second branded opening animation","opening",true);toggle("Reduce motion","Use a static opening mark and respect your phone animation settings","reducedMotion",false);section("Encryption");row(body,"◈","Default encryption format",if(defaultFormat()==Format.AGE)"age" else "7-Zip"){choose("Default encryption format",arrayOf("age","7-Zip"),if(defaultFormat()==Format.AGE)"age" else "7-Zip"){prefs.edit().putString("defaultFormat",it).apply();render()}};section("Privacy");toggle("Protect screenshots","Hide contents from screenshots and recent-app previews. App lock also enables this protection.","protectScreens",false){if(it)window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)};toggle("Lock EncryptIt","Require your device PIN, password or biometrics; hide previews while locked","lock",false){if(it){val km=getSystemService(KeyguardManager::class.java);if(!km.isDeviceSecure){prefs.edit().putBoolean("lock",false).apply();render();message("Configure a device screen lock","Set a PIN, password or biometrics in Android settings first.")}else lockApp()}};toggle("Activity history","Record dates and outcomes only, never passwords or file names","history",false);toggle("Progress notifications","Show percentage progress in the notification; Android may require a task indicator","progressNotifications",true);toggle("Completion notifications","Show an alert after a task. Android may show a mandatory progress indicator while working.","notifications",true);if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)row(body,"↗","Notification permissions","Manage alerts in Android settings"){messageNotificationSettings()};section("Privacy by design");val c=cardBox(body);c.addView(label("No internet permission ✓",18f,accent,true));gap(c,9);c.addView(label("No accounts, ads, analytics, trackers or crash reporting. File access is provided only by Android's file picker. Passwords are not retained. Selected storage providers and sharing apps may have their own network access.",14f,muted));section("About");val about=cardBox(body);about.addView(label("EncryptIt ${packageManager.getPackageInfo(packageName,0).versionName}",20f,text,true));gap(about,8);about.addView(label("Developed by Jonathan Jackson ©",14f,muted));gap(about,6);about.addView(label("EncryptIt by Jonathan Jackson – torusapps.com. Free software under GPL-3.0.",13f,muted));row(body,"↗","Check for updates","Open the EncryptIt page in your browser"){website("https://torusapps.com/encryptit/")};row(body,"↗","Website","torusapps.com/encryptit"){website("https://torusapps.com/encryptit/")};row(body,"↗","Privacy policy","How your data is handled"){website("https://torusapps.com/privacy/")};row(body,"↗","Email","hello@torusapps.com"){website("mailto:hello@torusapps.com")};row(body,"↗","More apps","torusapps.com"){website("https://torusapps.com")};row(body,"↗","Open source (GPL-3.0)","View source and licence"){website("https://github.com/CustomGPTer/encryptit")};row(body,"?","Open-source licences","Read the licence of each component"){licences()};row(body,"?","Limitations and help","Read before encrypting important files"){help()}}
    private fun toggle(title:String,sub:String,key:String,initial:Boolean,action:((Boolean)->Unit)?=null){val box=horizontal().apply{setPadding(dp(16),dp(14),dp(16),dp(14));background=shape(card,20,outline)};val words=vertical();words.addView(label(title,16f,text,true));gap(words,6);words.addView(label(sub,13f,muted));box.addView(words,LinearLayout.LayoutParams(0,-2,1f))
        val states=arrayOf(intArrayOf(android.R.attr.state_checked),intArrayOf());val faded=Color.argb(110,Color.red(accent),Color.green(accent),Color.blue(accent))
        val switch=Switch(this).apply{isChecked=prefs.getBoolean(key,initial);thumbTintList=ColorStateList(states,intArrayOf(accent,muted));trackTintList=ColorStateList(states,intArrayOf(faded,muted));trackTintMode=PorterDuff.Mode.SRC_IN;isClickable=false;isFocusable=false;importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_NO;setOnCheckedChangeListener{_,checked->prefs.edit().putBoolean(key,checked).apply();action?.invoke(checked);if(key=="lock"||key=="protectScreens")applyScreenPrivacy()}};box.addView(switch)
        // The whole row works the switch, and a screen reader hears the row's own name with "on" or "off".
        box.contentDescription="$title. $sub";box.tappable(20,Switch::class.java){switch.isChecked};box.setOnClickListener{switch.toggle()};add(body,box,margin=10)}
    private fun website(url:String){runCatching{startActivity(Intent(Intent.ACTION_VIEW,Uri.parse(url)))}.onFailure{message("No browser available",url)}}
    private fun messageNotificationSettings(){alert().setTitle("Notification permissions").setMessage("Android is currently preventing EncryptIt from posting notifications. You can allow alerts in your phone settings, or leave them disabled. Android may still show a mandatory task indicator.").setNegativeButton("Not now",null).setPositiveButton("Open settings"){_,_->runCatching{startActivity(Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,packageName))}.onFailure{message("Settings unavailable","Open Android Settings, Apps, EncryptIt, Notifications.")}}.showPrivate()}
    private fun alert()=AlertDialog.Builder(this,if(isDark)android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert)
    private fun choose(title:String,choices:Array<String>,selected:String,onSelect:(String)->Unit){alert().setTitle(title).setSingleChoiceItems(choices,choices.indexOf(selected)){d,i->d.dismiss();onSelect(choices[i])}.setNegativeButton("Cancel",null).showPrivate()}
    private fun AlertDialog.Builder.showPrivate():AlertDialog=show().also{protect(it)}
    private fun message(title:String,content:String){if(!isFinishing&&!isDestroyed)alert().setTitle(title).setMessage(content).setPositiveButton("OK",null).showPrivate()}
    private fun formatHelp(){message("Encryption formats","age (.age) is an open format using ChaCha20-Poly1305 authenticated encryption and scrypt password derivation. It detects tampering and requires compatible age software on another device. Folder collections are ZIP payloads inside age. Raw age files do not store source filenames. Keep the archive name or remember the original name and extension. This version supports binary, password-only age files; ASCII-armoured files, recipient-key files and very high scrypt work factors may require another compatible age application.\n\n7-Zip (.7z) uses AES-256 with password derivation and can open in compatible 7-Zip apps on other devices. Filename protection is optional. Choose age for selections containing only empty files or folders. It is not an authenticated-encryption format like age.\n\nYour password strength matters more than a larger marketing number. Never rely on a weak password.")}
    private fun help(){message("Before you encrypt","• Keep a backup and remember your password. No reset or master password is possible. Export important private encrypted copies before uninstalling EncryptIt or clearing its app data.\n\n• EncryptIt has no Internet permission. Storage providers selected through Android and other apps you explicitly share with may themselves sync files online. For local-only storage choose a local device or USB volume.\n\n• Other devices need compatible age or 7-Zip software. Password protection does not prevent access to already decrypted copies.\n\n• Android storage access varies by device, provider and USB filesystem. Normal unrooted encryption apps have the same Android restrictions; complete physical-drive and protected system-directory encryption is not available here.\n\n• Encryption may temporarily use app-private storage, particularly for folders, 7-Zip and decryption. If EncryptIt is closed during a job, it says so and cleans up at the next launch. A file or folder ending in \".part\" is incomplete. Flash storage cannot guarantee forensic erasure.\n\n• Raw age files do not store original filenames. A renamed archive restores under its new name. Folder ZIP payloads retain their internal filenames and the original dates. Files restored to a chosen folder get a new date.\n\n• One job or archive can hold up to 100,000 items. Links inside archives are left out for safety, and the result says so.\n\n• Files remain unchanged. A verified backup should exist before removing original copies.\n\n• A disconnected USB drive, full destination or unsupported provider may interrupt a task. Reconnect it and retry.\n\n• A compromised device, malicious keyboard or weak password reduces security.")}
    private fun storageInfo(){alert().setTitle("Encrypt from USB or SD card").setMessage("Choose a folder on a connected drive or card, and EncryptIt will encrypt what is in it. To save encrypted files onto the drive, tick \"Export encrypted file to a selected folder\" in the options that follow.\n\nConnect a USB drive with a USB-C OTG adapter, then pick it from the side menu of the file picker. Android and the drive decide which folders can be opened. Some drives limit the size of a single file, have read-only folders or need more power than the phone gives. Keep the drive connected until the job has finished.\n\nEncryptIt does not format or encrypt a whole drive.").setPositiveButton("Choose folder"){_,_->pickerMode=Mode.ENCRYPT;pickFolder(102)}.setNegativeButton("Cancel",null).showPrivate()}
    private fun history(){val events=prefs.getString("events","")?:"";alert().setTitle("Activity history").setMessage(if(events.isBlank())"No activity recorded. You can enable history in Settings." else events).setPositiveButton("Close",null).setNeutralButton("Clear history"){_,_->prefs.edit().remove("events").apply();Toast.makeText(this,"History cleared",Toast.LENGTH_SHORT).show()}.showPrivate()}
    private var preferred=Format.AGE
    private fun defaultFormat()=if(prefs.getString("defaultFormat","age")=="7-Zip")Format.SEVEN_Z else Format.AGE
    private fun pickFiles(format:Format=defaultFormat()){preferred=format;startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).putExtra(Intent.EXTRA_LOCAL_ONLY,true).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_ALLOW_MULTIPLE,pickerMode==Mode.ENCRYPT).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),101)}
    private fun pickFolder(code:Int){startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).putExtra(Intent.EXTRA_LOCAL_ONLY,true).addFlags(if(code==102)Intent.FLAG_GRANT_READ_URI_PERMISSION else Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION),code)}
    @Deprecated("Activity result callback") override fun onActivityResult(requestCode:Int,resultCode:Int,data:Intent?){
        super.onActivityResult(requestCode,resultCode,data)
        if(requestCode==107){if(resultCode==RESULT_OK)unlocked()else{unlockRefused();lockedScreen()};return}
        val uri=data?.data;val chosen=resultCode==RESULT_OK&&data!=null
        when(requestCode){
            101->{val uris=mutableListOf<Uri>();data?.clipData?.let{for(i in 0 until it.itemCount)it.getItemAt(i).uri?.let(uris::add)};uri?.let{if(it !in uris)uris.add(it)};val mode=pickerMode;val format=preferred;if(chosen&&uris.isNotEmpty())whenUnlocked{readSelection(uris,false){form(it,mode,format)}}}
            102->if(chosen&&uri!=null)whenUnlocked{readSelection(listOf(uri),true){form(it,Mode.ENCRYPT,defaultFormat())}}
            103->{val make=folderRequest;folderRequest=null;if(!chosen||uri==null)return // the form is still open, with everything in it
                if(make!=null)make(uri)else whenUnlocked{message("Selection expired","For privacy, passwords are not restored after Android recreates the app. Select the files and enter the password again.")}}
            105->if(chosen&&uri!=null)whenUnlocked{checksum(uri)}
            106->{val file=pendingExport;pendingExport=null;if(!chosen||uri==null)return
                if(file!=null)whenUnlocked{export(file,uri)}else whenUnlocked{message("Export expired","Android interrupted the selection. An empty destination file may remain; check the folder before selecting the encrypted file and destination again.")}}
        }
    }
    private fun progress(title:String,content:String,cancel:AtomicBoolean,stopping:String="Cancelling…"):ProgressDialog=ProgressDialog(this).apply{
        setTitle(title);setMessage(content);setCancelable(false);setButton(ProgressDialog.BUTTON_NEGATIVE,"Cancel"){_,_->cancel.set(true)};window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE);show();busyDialog=this
        getButton(ProgressDialog.BUTTON_NEGATIVE).setOnClickListener{cancel.set(true);setMessage(stopping);it.isEnabled=false}
    }
    private fun finished(dialog:ProgressDialog?){dialog?.dismiss();if(busyDialog==dialog)busyDialog=null}
    /** Looks up names and sizes away from the screen's own thread, so a large selection does not freeze it. */
    private fun readSelection(uris:List<Uri>,folder:Boolean,shared:Boolean=false,next:(List<SelectedFile>)->Unit){
        val ctx=applicationContext;val cancel=AtomicBoolean(false);var dialog:ProgressDialog?=null
        val show=Runnable{if(!isFinishing&&!isDestroyed&&!screenLocked)dialog=progress("Reading selection","Looking up ${uris.size} item${if(uris.size==1)"" else "s"}…",cancel)}
        handler.postDelayed(show,400);if(shared)shareReading=true
        Thread {
            while(Jobs.maintenance&&!cancel.get())Thread.sleep(40)
            val result=runCatching{uris.map{if(cancel.get())throw java.io.InterruptedIOException("Cancelled");LocalFiles.display(ctx,it,folder).copy(shared=shared)}}
            runOnUiThread{
                handler.removeCallbacks(show);finished(dialog);if(shared)shareReading=false
                if(cancel.get()&&shared)shareHandled=true
                if(!isFinishing&&!isDestroyed&&!cancel.get())whenUnlocked{result.onSuccess(next).onFailure{if(shared)shareHandled=true;message("Could not open",if(shared)"The app you shared from did not provide a readable file." else it.message?:"The selected file or folder is unavailable.")}}
            }
        }.start()
    }
    /** Handles a share or "Open with". It stays unhandled until its form is closed or its job starts, so the lock cannot lose it. */
    private fun consumeIntent(){
        if(screenLocked||shareHandled||shareReading)return;val i=intent?:return
        if(i.action!=Intent.ACTION_SEND&&i.action!=Intent.ACTION_SEND_MULTIPLE&&i.action!=Intent.ACTION_VIEW)return
        // Other apps can put anything here, so keep only real file addresses.
        @Suppress("DEPRECATION") val uris=runCatching{when(i.action){Intent.ACTION_SEND->listOf(i.extras?.get(Intent.EXTRA_STREAM));Intent.ACTION_SEND_MULTIPLE->(i.extras?.get(Intent.EXTRA_STREAM) as? List<*>).orEmpty();else->listOf(i.data)}.filterIsInstance<Uri>()}.getOrDefault(emptyList())
        if(uris.isEmpty()){shareHandled=true;message("No file was shared","EncryptIt works with files. Text and links cannot be encrypted here. Save it as a file first, or share the file itself.");return}
        if(uris.any{it.scheme!="content"}){shareHandled=true;message("Could not open","The app you shared from did not provide a readable file.");return}
        readSelection(uris,false,true){selected->form(selected,if(i.action==Intent.ACTION_VIEW || selected.all{it.name.endsWith(".age",true)||it.name.endsWith(".7z",true)})Mode.DECRYPT else Mode.ENCRYPT,fromShare=true)}
    }
    private fun field(hint:String,secret:Boolean=true):EditText=EditText(this).apply{this.hint=hint;setSingleLine(true);typeface=font(false);setTextColor(this@MainActivity.text);setHintTextColor(muted);inputType=if(secret)android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS else android.text.InputType.TYPE_CLASS_TEXT;filters=arrayOf(InputFilter.LengthFilter(1024));setPadding(dp(14),dp(12),dp(14),dp(12));background=shape(if(isDark)bg else Color.WHITE,14,outline);if(secret)transformationMethod=PasswordTransformationMethod.getInstance();importantForAutofill=View.IMPORTANT_FOR_AUTOFILL_NO}
    private fun check(label:String,initial:Boolean,container:LinearLayout):CheckBox=CheckBox(this).apply{this.text=label;typeface=font(false);setTextColor(this@MainActivity.text);isChecked=initial;buttonTintList=ColorStateList.valueOf(accent);minHeight=dp(48);setPadding(0,dp(6),0,dp(6));container.addView(this)}
    private fun radio(title:Int):RadioButton=RadioButton(this).apply{id=View.generateViewId();setText(title);typeface=font(false);setTextColor(this@MainActivity.text);buttonTintList=ColorStateList.valueOf(accent);minHeight=dp(48)}
    /** A stray tap outside or a single Back must not throw away a filled-in form. */
    private fun guardClose(dialog:AlertDialog,vararg fields:EditText?){dialog.setCanceledOnTouchOutside(false);dialog.setOnKeyListener{_,key,event->if((key==KeyEvent.KEYCODE_BACK||key==KeyEvent.KEYCODE_ESCAPE)&&fields.any{!it?.text.isNullOrEmpty()}){if(event.action==KeyEvent.ACTION_UP&&!event.isCanceled)alert().setTitle("Close this form?").setMessage("What you have entered will be cleared.").setNegativeButton("Keep editing",null).setPositiveButton("Close"){_,_->dialog.dismiss()}.showPrivate();true}else false}}
    private fun form(selected:List<SelectedFile>,mode:Mode,format:Format=defaultFormat(),detected:List<Format>?=null,fromShare:Boolean=false){
        if(Jobs.busy()){if(fromShare)shareHandled=true;message("Please wait","Finish the current operation or temporary cleanup first.");return}
        if(screenLocked||selected.isEmpty())return
        if(mode!=Mode.ENCRYPT&&detected==null){
            if(!Jobs.beginAuxiliary())return
            val ctx=applicationContext
            Toast.makeText(this,"Checking archive format…",Toast.LENGTH_SHORT).show()
            Thread {
                val result=runCatching{selected.map{LocalFiles.archiveFormat(ctx,it.uri)}}
                Jobs.auxiliary=false
                runOnUiThread{if(!isFinishing&&!isDestroyed)whenUnlocked{result.onSuccess{form(selected,mode,format,it,fromShare)}.onFailure{if(fromShare)shareHandled=true;message("Unsupported archive",it.message?:"Choose a supported encrypted file.")}}}
            }.start();return
        }
        if(mode==Mode.REKEY){if(selected.size!=1){message("Choose one archive","Select one encrypted archive to change its password.");return};changePasswordForm(selected.single(),detected!!.single());return}
        val layout=vertical().apply{setPadding(dp(18),dp(12),dp(18),dp(12))};val scroll=ScrollView(this).apply{addView(layout)}
        layout.addView(label("${selected.size} selected · ${selected.first().name}${if(selected.size>1)" and ${selected.size-1} more" else ""}",15f,muted,true));gap(layout,14)
        val known=selected.filter{it.size>=0&&!it.directory}.fold(0L){a,b->if(b.size>Long.MAX_VALUE-a)Long.MAX_VALUE else a+b.size};layout.addView(label("Known data: ${sizeText(known)}${if(selected.any{it.directory||it.size<0})" plus unknown-size items" else ""}. Estimate: reserve at least 2–3 times the known data size for staged archives plus 32 MB; actual needs depend on format and unknown items.",13f,muted));gap(layout,8);layout.addView(roundButton("Review selected items",false){message("Selected data",selected.joinToString("\n"){it.name+(if(it.directory)" · selected folder" else " · ${sizeText(it.size)}")})})
        val encrypt=mode==Mode.ENCRYPT;val formats=RadioGroup(this);var selectedFormat=format;var compress=false;var chosenCompression=false;var keepOriginal=true;var chosenOriginal=false
        if(encrypt){layout.addView(label("Encryption format",16f,text,true));val age=radio(R.string.format_age);val seven=radio(R.string.format_seven);formats.addView(age);formats.addView(seven);formats.check(if(format==Format.AGE)age.id else seven.id);formats.setOnCheckedChangeListener{_,id->selectedFormat=if(id==age.id)Format.AGE else Format.SEVEN_Z};layout.addView(formats);gap(layout,6);layout.addView(label("Compression can reduce the space needed for documents and text. Already compressed media may not get smaller, and compression uses time and battery.",13f,muted));gap(layout,6);val choice=RadioGroup(this);val yes=radio(R.string.compress_before);val no=radio(R.string.no_compression);choice.addView(yes);choice.addView(no);layout.addView(choice);choice.setOnCheckedChangeListener{_,id->chosenCompression=true;compress=id==yes.id}}
        val conceal=if(encrypt)check("Conceal names (format-dependent)",false,layout)else null
        val nameOptions=vertical();if(encrypt)layout.addView(nameOptions)
        val outputName=if(encrypt)field("Optional archive name",false).also{nameOptions.addView(it);nameOptions.addView(label("A custom name is applied for a single archive. For age it uses a ZIP payload to preserve the original filename.",12f,muted))}else null
        val combine=if(encrypt && selected.size>1)check("Combine selected items into one archive",true,layout)else null
        combine?.setOnCheckedChangeListener{_,checked->nameOptions.visibility=if(checked)View.VISIBLE else View.GONE;if(!checked)outputName?.text?.clear()}
        val verify=if(encrypt)check("Verify encrypted output (recommended)",true,layout)else null
        if(encrypt){gap(layout,8);layout.addView(label("Original files",16f,text,true));val choices=RadioGroup(this);val keep=radio(R.string.keep_originals);val remove=radio(R.string.guide_remove);choices.addView(keep);choices.addView(remove);layout.addView(choices);choices.setOnCheckedChangeListener{_,id->chosenOriginal=true;keepOriginal=id==keep.id};layout.addView(label("For safety, EncryptIt never deletes source files automatically. Check your new encrypted copy before removing any originals. The guide opens when the job has finished.",12f,muted))}
        val export=if(encrypt)check("Export encrypted file to a selected folder",false,layout)else null
        val keepVault=if(encrypt)check("Keep a private encrypted copy in EncryptIt",true,layout)else null
        val extract=if(mode==Mode.DECRYPT&&detected?.contains(Format.AGE)==true)check("Extract age ZIP payload into a folder (optional)",false,layout)else null
        if(extract!=null)layout.addView(label("Leave this off to recover an original ZIP file unchanged. Enable only when you deliberately want to extract an age folder collection. This option applies only to age. Raw age does not store the original filename; if you renamed the archive, check the restored filename and extension.",12f,muted))
        gap(layout,14);layout.addView(label(if(encrypt)"Choose a strong password" else "Archive password",16f,text,true));gap(layout,7);val password=field("Password");layout.addView(password);val confirm=if(encrypt)field("Repeat password").also{gap(layout,8);layout.addView(it)}else null
        val show=check("Show password",false,layout);show.setOnCheckedChangeListener{_,v->password.transformationMethod=if(v)null else PasswordTransformationMethod.getInstance();confirm?.transformationMethod=if(v)null else PasswordTransformationMethod.getInstance()}
        if(encrypt){val strength=label("Minimum 12 characters. A long unique passphrase is recommended.",12f,muted);layout.addView(strength);password.addTextChangedListener(object:TextWatcher{override fun beforeTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){};override fun onTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){strength.text=strengthLabel(s?.toString()?:"")};override fun afterTextChanged(s:Editable?){} });gap(layout,8);add(layout,roundButton("Generate a password",false){generator{value->password.setText(value);confirm?.setText(value)}})}
        gap(layout,10);layout.addView(label("No password recovery. Keep your password somewhere secure.",13f,if(isDark)Color.rgb(255,184,65)else Color.rgb(163,99,0),true))
        val dialog=alert().setTitle(when(mode){Mode.ENCRYPT->"Encryption options";Mode.DECRYPT->"Decrypt archive";Mode.VERIFY->"Verify archive";Mode.REKEY->"Change password"}).setView(scroll).setNegativeButton("Cancel",null).setPositiveButton(if(mode==Mode.VERIFY)"Verify" else "Continue",null).create();dialog.show();protect(dialog){password.text?.clear();confirm?.text?.clear();if(fromShare&&!screenLocked)shareHandled=true};guardClose(dialog,password,confirm,outputName);dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val p=password.text.toString();if(p.isEmpty()){password.error="Enter the password";return@setOnClickListener};if(encrypt && p.length<12){password.error="Use at least 12 characters";return@setOnClickListener};if(encrypt && p!=confirm?.text.toString()){confirm?.error="Passwords do not match";return@setOnClickListener};if(p.contains('\n')||p.contains('\r')||p.contains('\u0000')){password.error="Line breaks are not supported";return@setOnClickListener};if(encrypt && (!chosenCompression || !chosenOriginal)){Toast.makeText(this,"Choose compression and original-file options.",Toast.LENGTH_LONG).show();return@setOnClickListener};if(encrypt && export?.isChecked!=true && keepVault?.isChecked!=true){Toast.makeText(this,"Choose at least one output location.",Toast.LENGTH_LONG).show();return@setOnClickListener}
            val typed=outputName?.text?.toString()?.takeIf{it.isNotBlank()}
            if(typed!=null&&LocalFiles.archiveBase(typed)==null){outputName.error="Use a shorter name without / or \\";outputName.requestFocus();return@setOnClickListener}
            fun request(folder:Uri?)=TaskRequest(mode,selected,p.toByteArray(Charsets.UTF_8),selectedFormat,compress,conceal?.isChecked==true,combine?.isChecked!=false,verify?.isChecked!=false,keepOriginal,folder,keepVault?.isChecked!=false,extract?.isChecked==true,outputName=typed)
            submit(dialog,mode==Mode.DECRYPT || export?.isChecked==true,::request)
        }
    }
    /** Starts the job, asking for a folder first if one is needed. Backing out of the folder picker returns to the form. */
    private fun submit(dialog:AlertDialog,needsFolder:Boolean,request:(Uri?)->TaskRequest){
        if(!needsFolder){val job=request(null);dialog.dismiss();start(job);return}
        folderRequest={folder->val job=request(folder);dialog.dismiss();heldRequest=job;whenUnlocked{heldRequest=null;start(job)}}
        pickFolder(103)
    }
    private fun changePasswordForm(item:SelectedFile,detected:Format){
        val v=vertical().apply{setPadding(dp(18),dp(16),dp(18),dp(16))}; val scroll=ScrollView(this).apply{addView(v)}
        v.addView(label("A new encrypted copy will be saved and verified. The existing archive remains unchanged and can still be opened with its original password. Keep a verified backup; this does not revoke access to any older copy.",14f,muted));gap(v,12)
        val old=field("Current archive password");val next=field("New password (12+ characters)");val repeat=field("Repeat new password");v.addView(old);gap(v,10);v.addView(next);gap(v,10);v.addView(repeat)
        val isSeven=detected==Format.SEVEN_Z
        val conceal=check("Keep filenames protected in the new 7-Zip archive (recommended)",isSeven,v).apply{visibility=if(isSeven)View.VISIBLE else View.GONE};val compress=check("Compress the new 7-Zip archive",false,v).apply{visibility=if(isSeven)View.VISIBLE else View.GONE}
        if(isSeven)v.addView(label("Filename protection is enabled by default to avoid revealing previously protected names. Untick only if you deliberately want names to be visible.",12f,muted))else v.addView(label("The new archive has a different name. Raw age files do not store the original filename, so the restored file is named after the archive.",12f,muted))
        val strength=label(strengthLabel(""),12f,muted);v.addView(strength);next.addTextChangedListener(object:TextWatcher{override fun beforeTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){};override fun onTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){strength.text=strengthLabel(s?.toString()?:"")};override fun afterTextChanged(s:Editable?){} })
        val export=check("Also export the new encrypted copy",false,v)
        val dialog=alert().setTitle("Change encryption password").setView(scroll).setNegativeButton("Cancel",null).setPositiveButton("Continue",null).create();dialog.show();protect(dialog){old.text?.clear();next.text?.clear();repeat.text?.clear()};guardClose(dialog,old,next,repeat)
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener{val a=old.text.toString();val b=next.text.toString();if(a.isEmpty()){old.error="Enter current password";return@setOnClickListener};if(b.length<12||b==a){next.error="Choose a different password with at least 12 characters";return@setOnClickListener};if(b!=repeat.text.toString()){repeat.error="Passwords do not match";return@setOnClickListener};if((a+b).any{it=='\n'||it=='\r'||it=='\u0000'}){next.error="Unsupported control character";return@setOnClickListener}
            fun request(folder:Uri?)=TaskRequest(Mode.REKEY,listOf(item),a.toByteArray(Charsets.UTF_8),compress=compress.isChecked,concealName=conceal.isChecked,destination=folder,newPassword=b.toByteArray(Charsets.UTF_8))
            submit(dialog,export.isChecked,::request)}
    }
    /** Files shared from another app can be read only while this screen is open, unless the access is passed on to the service. */
    private fun launchService(req:TaskRequest){
        val service=Intent(this,EncryptionService::class.java);val shared=req.files.filter{it.shared}.map{it.uri}
        if(shared.isEmpty()){startForegroundService(service);return}
        val passed=Intent(service).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);passed.clipData=ClipData.newRawUri(null,shared[0]).also{clip->shared.drop(1).forEach{clip.addItem(ClipData.Item(it))}}
        // A very large share may not fit in one request. The job then needs this screen to stay open, as before.
        try{startForegroundService(passed)}catch(error:RuntimeException){if(generateSequence<Throwable>(error){it.cause}.none{it is TransactionTooLargeException||it is SecurityException})throw error;startForegroundService(service)}
    }
    private fun start(req:TaskRequest){
        if(!Jobs.submit(req)){req.wipePasswords();message("Please wait","Finish the current operation first.");return}
        shareHandled=true;if(req.mode==Mode.ENCRYPT)Jobs.guide=null;page=0;render()
        try {launchService(req)}
        catch(e:Exception){req.wipePasswords();Jobs.request=null;Jobs.state=JobState(false,"Could not start",e.message?:"Try again",completedAt=System.currentTimeMillis());updateStatus();return}
        if(Build.VERSION.SDK_INT>=33 && (prefs.getBoolean("notifications",true)||prefs.getBoolean("progressNotifications",true)) && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED && !prefs.getBoolean("notificationAsked",false)){
            prefs.edit().putBoolean("notificationAsked",true).apply()
            runCatching{requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),108)}
        }
    }
    private fun checksum(uri:Uri){
        if(!Jobs.beginAuxiliary()){message("Please wait","Finish the current operation first.");return}
        val cancel=AtomicBoolean(false);val dialog=progress("Calculating SHA-256","Reading selected file…",cancel)
        val ctx=applicationContext
        Thread {
            val result=runCatching{LocalFiles.read(ctx,uri).use{input->LocalFiles.digest(input){if(cancel.get())throw java.io.InterruptedIOException("Cancelled")}}.joinToString(""){"%02x".format(it)}}
            Jobs.auxiliary=false
            runOnUiThread{finished(dialog);if(!isFinishing&&!isDestroyed&&!cancel.get())whenUnlocked{result.onSuccess{hash->alert().setTitle("SHA-256 checksum").setMessage(hash).setPositiveButton("Copy"){_,_->copyText("SHA-256",hash)}.setNegativeButton("Close",null).showPrivate()}.onFailure{message("Unable to read file",it.message?:"Try again")}}}
        }.start()
    }
    private fun export(file:File,uri:Uri){
        if(!Jobs.beginAuxiliary()){message("Please wait","Finish the current operation before exporting. Check the newly chosen destination for an empty file.");return}
        val cancel=AtomicBoolean(false);val dialog=progress("Exporting encrypted file","Writing and checking your destination copy…",cancel,"Cancelling and checking destination…")
        val ctx=applicationContext
        Thread {
            val check={if(cancel.get())throw java.io.InterruptedIOException("Cancelled")}
            // Only a file that this export created may be removed if it fails. An unknown size counts as the user's own file.
            val replacing=runCatching{ctx.contentResolver.openFileDescriptor(uri,"r")?.use{it.statSize}?:-1L}.getOrDefault(-1L)!=0L
            val result=runCatching{file.inputStream().use{src->ctx.contentResolver.openOutputStream(uri,"wt")?.use{dest->LocalFiles.copy(src,dest,cancellation=check)}?:error("Could not open destination")};LocalFiles.verifyCopy(ctx,file,uri,check)}
            val removed=result.isFailure&&!replacing&&runCatching{android.provider.DocumentsContract.deleteDocument(ctx.contentResolver,uri)}.getOrDefault(false)
            Jobs.auxiliary=false
            runOnUiThread{finished(dialog);if(!isFinishing&&!isDestroyed)whenUnlocked{message(if(result.isSuccess)"Export verified" else "Export not completed",if(result.isSuccess)"The encrypted copy was saved and checked. The password is still required." else "${(result.exceptionOrNull()?.message?:"Try again").trimEnd('.')}. The private copy in EncryptIt is unchanged."+(if(replacing)" The file you chose to replace is now incomplete. Export again to replace it, or delete it." else if(!removed)" An incomplete copy may remain in the folder you chose." else ""))}}
        }.start()
    }
    /** Walks the user through checking the encrypted copy before they remove their own originals. EncryptIt never deletes them. */
    private fun originalsGuide(){
        val guide=Jobs.guide?:return;val copies=guide.privateCopies.map{File(LocalFiles.vault(this),it)}.filter{it.isFile};val left=copies.filter{it.name !in guide.tested}
        val v=vertical().apply{setPadding(dp(18),dp(12),dp(18),dp(12))};lateinit var dialog:AlertDialog
        fun step(number:Int,title:String,content:String){if(number>1)gap(v,20);v.addView(label("$number. $title",16f,text,true));gap(v,6);v.addView(label(content,14f,muted))}
        fun action(title:String,run:()->Unit){gap(v,10);add(v,roundButton(title,false){run()})}
        step(1,"Test the encrypted copy",when{copies.isEmpty()->"Check that the file in your chosen folder opens with your password.";left.isEmpty()->"✓ Tested. It opens with your password.";else->"Make sure it opens with your password before you remove anything."+(if(copies.size>1)" ${copies.size-left.size} of ${copies.size} tested." else "")})
        if(copies.isEmpty())action("Choose the file and test it"){dialog.dismiss();pickerMode=Mode.VERIFY;pickFiles()}
        else left.firstOrNull()?.let{file->action(if(copies.size>1)"Test ${file.name.take(40)}" else "Test now"){dialog.dismiss();form(listOf(SelectedFile(Uri.fromFile(file),file.name,false,file.length())),Mode.VERIFY)}}
        step(2,"Keep a second copy somewhere safe",if(copies.isEmpty())"Keep the encrypted file in more than one place, such as another drive." else if(guide.exported)"A copy is in the folder you chose. The one inside EncryptIt is deleted if the app is uninstalled or its data is cleared." else "Your only copy is inside EncryptIt. It is deleted if the app is uninstalled or its data is cleared.")
        if(!guide.exported)copies.firstOrNull()?.let{file->action("Save a copy to a folder"){dialog.dismiss();if(copies.size==1)exportCopy(file)else{page=3;render()}}}
        step(3,"Remove the originals yourself","EncryptIt never deletes them. Delete them in your files or gallery app, or in the app they came from, then empty its bin.")
        gap(v,10);v.addView(label(guide.originals.take(30).joinToString("\n"){"• "+it.name+(if(it.directory)" (folder)" else if(it.size>=0)" · ${sizeText(it.size)}" else "")}+(if(guide.originals.size>30)"\n…and ${guide.originals.size-30} more" else ""),13f,text))
        action("Open Files"){openFilesApp()}
        dialog=alert().setTitle("Before you remove originals").setView(ScrollView(this).apply{addView(v)}).setPositiveButton("Done"){_,_->Jobs.guide=null;render()}.setNegativeButton("Later",null).showPrivate()
    }
    private fun openFilesApp(){
        val storage=Intent(Intent.ACTION_VIEW).setDataAndType(Uri.parse("content://com.android.externalstorage.documents/root/primary"),"vnd.android.document/root")
        for(app in listOf(storage,Intent("samsung.myfiles.intent.action.LAUNCH_MY_FILES")))if(runCatching{startActivity(app)}.isSuccess)return
        message("Open your files app","This phone did not offer a files app. Open the one you normally use to find and delete the originals.")
    }
    private fun exportCopy(file:File){pendingExport=file;startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).putExtra(Intent.EXTRA_LOCAL_ONLY,true).setType(LocalFiles.archiveType(file.name)).addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,file.name),106)}
    private fun licences(){
        val items=listOf("EncryptIt · GNU GPL version 3" to "encryptit-gpl-3.0.txt","EncryptIt · additional terms" to "encryptit-notice.txt","7-Zip 26.06 · licence" to "7zip-license.txt","7-Zip 26.06 · GNU LGPL" to "7zip-lgpl.txt","7-Zip 26.06 · unRAR terms" to "7zip-unrar.txt","Bouncy Castle 1.87 · licence" to "bouncy-castle-1.87.txt","Kotlin · Apache License 2.0" to "kotlin-apache-2.0.txt","Manrope font · SIL Open Font License" to "manrope-ofl.txt","Android NDK runtime · notices" to "NOTICE.toolchain")
        alert().setTitle("Open-source licences").setItems(items.map{it.first}.toTypedArray()){_,i->licence(items[i].first,items[i].second)}.setPositiveButton("Close",null).setNeutralButton("Source code"){_,_->website("https://github.com/CustomGPTer/encryptit")}.showPrivate()
    }
    /** Shown line by line, because one of the notices is very long. */
    private fun licence(title:String,file:String){
        val lines=ArrayList<String>();val dialogText=text
        val adapter=object:BaseAdapter(){override fun getCount()=lines.size;override fun getItem(i:Int)=lines[i];override fun getItemId(i:Int)=i.toLong();override fun isEnabled(i:Int)=false
            override fun getView(i:Int,old:View?,parent:ViewGroup?):View=((old as? TextView)?:label("",12f,dialogText).apply{setPadding(dp(20),dp(2),dp(20),dp(2))}).apply{this.text=lines[i]}}
        val list=ListView(this).apply{divider=null;isFastScrollEnabled=true;this.adapter=adapter}
        alert().setTitle(title).setView(list).setPositiveButton("Close",null).showPrivate()
        val ctx=applicationContext;Thread{val read=runCatching{ctx.assets.open("licences/$file").bufferedReader().use{it.readLines()}}.getOrDefault(listOf("This notice could not be opened."));runOnUiThread{lines.addAll(read);adapter.notifyDataSetChanged()}}.start()
    }
    private fun strengthLabel(p:String):String=PasswordQuality.describe(p)
    private fun strengthTool(){val v=vertical().apply{setPadding(dp(18),dp(15),dp(18),dp(15))};val f=field("Type a password");v.addView(f);gap(v,10);val status=label(strengthLabel(""),14f,muted);v.addView(status);f.addTextChangedListener(object:TextWatcher{override fun beforeTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){};override fun onTextChanged(s:CharSequence?,a:Int,b:Int,c:Int){status.text=strengthLabel(s?.toString()?:"")};override fun afterTextChanged(s:Editable?){} });val d=alert().setTitle("Password strength").setView(v).setPositiveButton("Close",null).create();d.show();protect(d){f.text?.clear()}}
    private fun generator(use:((String)->Unit)?){val v=vertical().apply{setPadding(dp(18),dp(15),dp(18),dp(15))};val out=label("",17f,text,true).apply{setTextIsSelectable(true);setPadding(dp(14),dp(14),dp(14),dp(14));background=shape(card,15,outline)};v.addView(out);gap(v,13);val words=check("Memorable passphrase",false,v);val size=label("Length: 24 characters",14f,muted);v.addView(size);val slider=SeekBar(this).apply{min=12;max=64;progress=24;contentDescription="Password length";progressTintList=ColorStateList.valueOf(accent);thumbTintList=ColorStateList.valueOf(accent);progressBackgroundTintList=ColorStateList.valueOf(muted)};v.addView(slider);fun generate(){if(words.isChecked){out.text=(1..10).joinToString("-"){wordList[rng.nextInt(wordList.size)]};size.setText(R.string.random_words)}else{val alphabet="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%&*+-_=?.";out.text=(1..slider.progress).map{alphabet[rng.nextInt(alphabet.length)]}.joinToString("");size.text=getString(R.string.password_length,slider.progress)}};words.setOnCheckedChangeListener{_,b->slider.isEnabled=!b;generate()};slider.setOnSeekBarChangeListener(object:SeekBar.OnSeekBarChangeListener{override fun onProgressChanged(s:SeekBar?,p:Int,u:Boolean){generate()};override fun onStartTrackingTouch(s:SeekBar?){};override fun onStopTrackingTouch(s:SeekBar?){} });gap(v,10);v.addView(roundButton("Generate again",false){generate()});generate();val dialog=alert().setTitle("Password generator").setView(v).setPositiveButton(if(use==null)"Copy" else "Use password"){_,_->if(use==null)copyText("Generated password",out.text.toString())else use(out.text.toString())}.setNegativeButton("Close",null).create();dialog.show();protect(dialog){out.text=""}}
    private fun copyText(name:String,value:String){val clip=ClipData.newPlainText(name,value);if(Build.VERSION.SDK_INT>=33)clip.description.extras=PersistableBundle().apply{putBoolean("android.content.extra.IS_SENSITIVE",true)};getSystemService(android.content.ClipboardManager::class.java).setPrimaryClip(clip);Toast.makeText(this,"Copied. Keep clipboard content private.",Toast.LENGTH_SHORT).show()}
    private fun lockedScreen(){screenLocked=true;clearSensitive();busyDialog?.hide();drawLocked()}
    private fun drawLocked(){val v=vertical().apply{setBackgroundColor(bg);gravity=Gravity.CENTER;setPadding(dp(28),dp(28),dp(28),dp(28))};val image=ImageView(this).apply{setImageResource(R.drawable.app_icon)};v.addView(image,LinearLayout.LayoutParams(dp(100),dp(100)));gap(v,20);v.addView(label("EncryptIt is locked",24f,text,true));gap(v,12);add(v,roundButton("Unlock"){lockApp()});setContentView(v)}
    private fun lockApp(){lockedScreen();val km=getSystemService(KeyguardManager::class.java);if(!km.isDeviceSecure){message("Device lock unavailable","Open your phone's Settings, then Security or Lock screen, and configure a secure PIN or password. Return to EncryptIt and tap Unlock. Do not clear app data; your private encrypted files would be removed.");return};try{if(Build.VERSION.SDK_INT>=30){val prompt=BiometricPrompt.Builder(this).setTitle("Unlock EncryptIt").setSubtitle("Privacy by design").setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG or android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL).build();prompt.authenticate(CancellationSignal(),mainExecutor,object:BiometricPrompt.AuthenticationCallback(){override fun onAuthenticationSucceeded(result:BiometricPrompt.AuthenticationResult?){unlocked()};override fun onAuthenticationError(errorCode:Int,errString:CharSequence?){unlockRefused()}})}else @Suppress("DEPRECATION") startActivityForResult(km.createConfirmDeviceCredentialIntent("Unlock EncryptIt","Verify your identity"),107)}catch(_:Exception){lockedScreen()}}
    private val wordList=("acorn anchor apple apricot arrow atlas autumn bamboo basin beacon berry birch blade bloom bluebell boat breeze brick brook brush butterfly cabin cactus canoe canyon cedar chalk cherry chestnut circle cloud clover coast cobalt comet coral crane creek crystal daisy dawn delta dune eagle earth echo elm ember fern field finch firefly flame flint flute forest frost galaxy garden gate ginger glacier glass globe grain granite grape grass grove harbour haven hawk hazel heather hill honey horizon iris island ivory jade jasmine juniper kettle kiwi lake lantern lark laurel leaf lemon lilac lily linen locket lotus maple marble meadow melon mint mist moon moss mountain nectar night oak ocean olive onyx opal orange orchid otter owl palm pebble pearl pine plum pond poppy quartz rabbit rain raven reed reef ridge river robin rose ruby sail sage sand scarlet shell shore silk silver sky snow sparrow spruce star stone storm stream summit sun swan teal thistle thyme tiger timber topaz trail tulip valley velvet violet walnut wave wheat willow wind winter wren yarrow zephyr zinc amber amethyst almond alpine anvil ash aspen aurora basil beach bell bison blaze blossom boulder branch brass bronze canvas caraway cardinal cascade castle cave cinnamon citrine cliff copper cosmos cotton crescent cypress dahlia damson dapple desert diamond dragon dune dust elm emerald falcon feather fig fjord flax fox freesia garnet gold graphite hare heron hibiscus holly indigo ivy jasper kale kelp kestrel lagoon lavender leather limestone lime lynx magnolia mango marsh mercury meteor mulberry mushroom myrtle nebula nutmeg obsidian ochre orchard pansy papaya peach pepper petal pigeon pocket prairie primrose rainbow rattan redwood ripple saffron sandstone sequoia shadow sienna slate solar sorrel spectrum spring steel sunflower sunset tamarind tawny thunder tortoise turquoise twilight vanilla vine water woven zinnia").split(' ').distinct()
}
