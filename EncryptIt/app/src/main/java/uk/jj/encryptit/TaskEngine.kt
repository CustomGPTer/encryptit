// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import android.app.*
import android.content.*
import android.database.Cursor
import android.net.Uri
import android.os.*
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.io.*
import java.nio.file.Files
import android.os.storage.StorageManager
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

data class SelectedFile(val uri: Uri, val name: String, val directory: Boolean = false, val size: Long = -1)
enum class Mode { ENCRYPT, DECRYPT, VERIFY, REKEY }
enum class Format { AGE, SEVEN_Z }
data class TaskRequest(val mode: Mode, val files: List<SelectedFile>, val password: ByteArray,
    val format: Format = Format.AGE, val compress: Boolean = false, val concealName: Boolean = false,
    val combine: Boolean = true, val verify: Boolean = true, val retainOriginals: Boolean = true,
    val destination: Uri? = null, val keepVaultCopy: Boolean = true, val extractAgeArchive: Boolean = false,
    val newPassword: ByteArray? = null, val outputName: String? = null) {
    fun wipePasswords(){password.fill(0);newPassword?.fill(0)}
}

data class JobState(val running: Boolean = false, val title: String = "Ready", val detail: String = "", val percent: Int = -1, val success: Boolean = false, val completedAt: Long = 0)

object Jobs {
    @Volatile var state = JobState()
    @Volatile var cancelled = false
    @Volatile var process: java.lang.Process? = null
    @Volatile var request: TaskRequest? = null
    @Volatile var maintenance = false
    @Volatile var auxiliary = false
    @Volatile var cleanupWarning = false
    @Synchronized fun beginMaintenance():Boolean { if(state.running||maintenance||auxiliary)return false;maintenance=true;return true }
    @Synchronized fun beginAuxiliary():Boolean { if(state.running||maintenance||auxiliary)return false;auxiliary=true;return true }
    fun busy() = state.running || maintenance || auxiliary
    @Synchronized fun submit(req: TaskRequest): Boolean {
        if (busy() || request != null) return false
        request = req; cancelled = false; state = JobState(true, "Preparing", "Checking selected files…")
        return true
    }
    fun stop() { cancelled = true; process?.let { runCatching { it.destroyForcibly() } } }
    fun check() { if (cancelled || Thread.currentThread().isInterrupted) throw InterruptedIOException("Cancelled") }
}

object LocalFiles {
    fun cleanPrivateTree(file: File):Boolean {
        return runCatching {
            if (Files.isSymbolicLink(file.toPath())) return@runCatching file.delete()
            var ok=true;file.listFiles()?.forEach { if(!cleanPrivateTree(it))ok=false }
            (file.delete()||!file.exists())&&ok
        }.getOrDefault(false)
    }
    fun vault(context: Context) = File(context.filesDir, "vault").apply { mkdirs() }
    fun display(context: Context, uri: Uri, directory: Boolean = false): SelectedFile {
        if (uri.scheme == "file") { val f = File(uri.path ?: error("Missing file")); return SelectedFile(uri, f.name, f.isDirectory, f.length()) }
        var name = if (directory) "Selected folder" else "Selected file"
        var size = -1L
        val document = if (directory) DocumentsContract.buildDocumentUriUsingTree(uri, DocumentsContract.getTreeDocumentId(uri)) else uri
        context.contentResolver.query(document, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) { val n = c.getColumnIndex(OpenableColumns.DISPLAY_NAME); if (n >= 0 && !c.isNull(n)) name = c.getString(n)
                val s = c.getColumnIndex(OpenableColumns.SIZE); if (s >= 0 && !c.isNull(s)) size = c.getLong(s) }
        }
        return SelectedFile(uri, name, directory, size)
    }
    fun safeName(name: String): String {
        val clean=name.replace(Regex("[\\\\/\\u0000-\\u001F]"),"_").let{if(it.isBlank()||it=="."||it=="..")"File" else it}
        val suffix=when{clean.endsWith(".zip.age",true)->clean.takeLast(8);clean.endsWith(".age",true)->clean.takeLast(4);clean.endsWith(".7z",true)->clean.takeLast(3);else->""}
        var stem=clean.dropLast(suffix.length)
        while(stem.toByteArray(Charsets.UTF_8).size+suffix.length>200){stem=stem.dropLast(if(stem.length>1&&stem.last().isLowSurrogate()&&stem[stem.lastIndex-1].isHighSurrogate())2 else 1)}
        return stem+suffix
    }
    fun unique(dir: File, proposed: String): File {
        val name = checkedName(proposed); var candidate = File(dir, name); var number = 2
        while (candidate.exists()) { val dot = if(name.endsWith(".zip.age",true))name.length-8 else name.lastIndexOf('.'); val stem = if (dot > 0) name.substring(0,dot) else name; val ext = if (dot > 0) name.substring(dot) else ""; candidate = File(dir, "$stem ($number)$ext"); number++ }
        checkedName(candidate.name);return candidate
    }
    fun read(context: Context, uri: Uri): InputStream = context.contentResolver.openInputStream(uri) ?: throw IOException("Cannot open selected file")
    fun archiveFormat(context:Context,uri:Uri):Format = read(context,uri).use{identifyArchive(it)}
    fun identifyArchive(input:InputStream):Format {
        val age="age-encryption.org/v1\n".toByteArray(Charsets.US_ASCII)
        val seven=byteArrayOf(0x37,0x7a,0xbc.toByte(),0xaf.toByte(),0x27,0x1c)
        val head=ByteArray(age.size);var at=0
        while(at<head.size){val n=input.read(head,at,head.size-at);if(n<=0)break;at+=n}
        return when {
            at>=seven.size && head.copyOf(seven.size).contentEquals(seven)->Format.SEVEN_Z
            at==age.size && head.contentEquals(age)->Format.AGE
            else->throw IOException("This is not a supported binary password-encrypted age or 7-Zip archive.")
        }
    }
    fun checkedName(name:String):String {
        require(safeName(name)==name){"The name is too long or unsupported. Choose a shorter supported name; originals are unchanged."}
        return name
    }
    fun checkSourceDigest(context:Context,uri:Uri,expected:ByteArray){
        val actual=read(context,uri).use{digest(it)}
        require(MessageDigest.isEqual(expected,actual)){"The selected file changed while being read. Keep the original and retry after it is stable."}
    }
    fun copy(input: InputStream, out: OutputStream, onBytes: (Long) -> Unit = {}, cancellation:()->Unit={Jobs.check()}) {
        val buffer = ByteArray(65536)
        try { while (true) { cancellation(); val n = input.read(buffer); if (n < 0) break; if (n > 0) { out.write(buffer,0,n); onBytes(n.toLong()) } }; out.flush() }
        finally { buffer.fill(0) }
    }
    fun digest(input:InputStream,check:()->Unit={Jobs.check()}):ByteArray {
        val md=MessageDigest.getInstance("SHA-256");val bytes=ByteArray(65536)
        try{while(true){check();val n=input.read(bytes);if(n<0)break;if(n>0)md.update(bytes,0,n)};return md.digest()}finally{bytes.fill(0)}
    }
    fun verifyCopy(context:Context,source:File,destination:Uri,check:()->Unit={Jobs.check()}){
        val expected=source.inputStream().use{digest(it,check)}
        val actual=read(context,destination).use{digest(it,check)}
        require(MessageDigest.isEqual(expected,actual)){"Destination copy could not be verified"}
    }
    fun childDocs(context: Context, tree: Uri, id: String): List<SelectedFile> {
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, id)
        val result = mutableListOf<SelectedFile>()
        val projection = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE)
        context.contentResolver.query(children, projection, null, null, null)?.use { c -> while (c.moveToNext()) {
            Jobs.check(); val childId = c.getString(0); val mime = c.getString(2); result.add(SelectedFile(DocumentsContract.buildDocumentUriUsingTree(tree, childId), c.getString(1) ?: "File", mime == DocumentsContract.Document.MIME_TYPE_DIR, if(c.isNull(3)) -1 else c.getLong(3)))
            require(result.size <= 20000) { "Too many entries in this folder" }
        } } ?: throw IOException("The selected storage is unavailable")
        return result
    }
    fun exportFile(context: Context, tree: Uri, parent: Uri, file: File): Uri {
        Jobs.check(); require(!Files.isSymbolicLink(file.toPath())) { "Symbolic links cannot be exported" }
        val provider = context.contentResolver
        val mime = when { file.name.endsWith(".7z",true) -> "application/x-7z-compressed"; file.name.endsWith(".age",true) -> "application/age"; else -> android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(file.extension.lowercase()) ?: "application/octet-stream" }
        val uri = DocumentsContract.createDocument(provider, parent, mime, file.name) ?: throw IOException("Could not create destination file")
        try { file.inputStream().use { input -> provider.openOutputStream(uri, "w")?.use { out -> copy(input, out) } ?: throw IOException("Could not write destination file") };verifyCopy(context,file,uri) }
        catch (error: Exception) { if(!runCatching { DocumentsContract.deleteDocument(provider, uri) }.getOrDefault(false)) throw IOException("Incomplete destination file may remain. Check and remove only the incomplete copy yourself.",error); throw error }
        return uri
    }
    fun exportTree(context: Context, tree: Uri, source: File) {
        val root = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        if (!source.isDirectory) { exportFile(context,tree,root,source); return }
        fun visit(file: File, parent: Uri, depth: Int) {
            Jobs.check(); require(depth < 100 && !Files.isSymbolicLink(file.toPath())) { "Unsupported archive structure" }
            if (file.isDirectory) {
                val dir = DocumentsContract.createDocument(context.contentResolver, parent, DocumentsContract.Document.MIME_TYPE_DIR, file.name) ?: throw IOException("Could not create destination folder")
                try { file.listFiles()?.forEach { visit(it,dir,depth+1) } }
                catch(error:Exception){if(!runCatching{DocumentsContract.deleteDocument(context.contentResolver,dir)}.getOrDefault(false))throw IOException("Incomplete destination folder may remain. Check the destination yourself.",error);throw error}
            } else exportFile(context,tree,parent,file)
        }
        visit(source,root,0)
    }
}

class TaskEngine(private val context: Context, private val req: TaskRequest, private val update: (JobState) -> Unit) {
    private val workspace = File(context.cacheDir, "encryptit-tasks/${UUID.randomUUID()}").apply { mkdirs() }
    private var copied = 0L
    private var entries = 0
    private var completedUnits=0
    private var publishedCopies=0
    private var lastAllocationCheck=0L
    private var cachedAllocatable=Long.MAX_VALUE
    private fun status(title: String, detail: String, percent: Int = -1) = update(JobState(true,title,detail,percent))
    private fun checkSpace(n: Long) {
        val usable=workspace.usableSpace
        val now=SystemClock.elapsedRealtime();if(now-lastAllocationCheck>2000||lastAllocationCheck==0L){cachedAllocatable=runCatching{val manager=context.getSystemService(StorageManager::class.java);manager.getAllocatableBytes(manager.getUuidForPath(workspace))}.getOrDefault(usable);lastAllocationCheck=now}
        if(n>0 && n>minOf(usable,cachedAllocatable)-32L*1024*1024)throw IOException("Not enough free temporary storage for this operation")
    }
    private fun stage(item: SelectedFile, target: File, tree: Uri? = null, depth: Int = 0) {
        Jobs.check(); require(depth < 90 && ++entries <= 20000) { "Folder is too large or deeply nested" }
        require(LocalFiles.safeName(item.name)==item.name){"A selected name is too long or contains unsupported characters. Rename it yourself or select a different file; no source was changed."}
        require(req.format!=Format.SEVEN_Z || ':' !in item.name){"7-Zip does not support this selected name in EncryptIt. Use age or rename the source yourself."}
        val output = File(target,item.name)
        require(!output.exists()){ "Selected names conflict. Choose the items separately to preserve their names." }
        if (item.directory) {
            if (!output.mkdir()) throw IOException("Unable to create temporary folder")
            val rootTree = tree ?: item.uri
            val id = if(tree == null) DocumentsContract.getTreeDocumentId(item.uri) else DocumentsContract.getDocumentId(item.uri)
            LocalFiles.childDocs(context,rootTree,id).forEach { stage(it,output,rootTree,depth+1) }
        } else {
            checkSpace(item.size)
            LocalFiles.read(context,item.uri).use { src -> output.outputStream().use { out -> LocalFiles.copy(src,out,{ n -> copied += n; if (copied % (1024*1024) < n){checkSpace(1024L*1024);status("Preparing selected files", "${copied / (1024*1024)} MB copied")} }) } }
            require(item.size<0 || output.length()==item.size){"The selected file changed size while being read. Select it again when it is stable."}
            LocalFiles.checkSourceDigest(context,item.uri,output.inputStream().use{LocalFiles.digest(it)})
        }
    }
    private fun zip(source: File, target: File) {
        ZipOutputStream(BufferedOutputStream(target.outputStream())).use { out ->
            out.setLevel(if(req.compress) 6 else 0)
            fun walk(file: File, path: String) {
                Jobs.check(); require(!Files.isSymbolicLink(file.toPath())) { "Unsupported link" }
                if (file.isDirectory) { out.putNextEntry(ZipEntry("$path/")); out.closeEntry(); file.listFiles()?.forEach { walk(it,"$path/${it.name}") } }
                else { out.putNextEntry(ZipEntry(path)); file.inputStream().use { LocalFiles.copy(it,out,{checkSpace(65536)}) }; out.closeEntry() }
            }
            source.listFiles()?.forEach { walk(it,it.name) }
        }
    }
    private fun unzip(source: File, target: File) {
        val base = target.canonicalFile
        var count = 0
        ZipInputStream(BufferedInputStream(source.inputStream())).use { stream ->
            while (true) {
                Jobs.check(); val entry = stream.nextEntry ?: break
                require(++count <= 20000) { "Archive contains too many files" }
                val name = entry.name
                require(!name.startsWith('/') && !name.contains('\\') && !name.contains('\u0000')) { "Unsafe archive path" }
                val output = File(base,name).canonicalFile
                require(output.path.startsWith(base.path + File.separator) && output != base) { "Unsafe archive path" }
                if (entry.isDirectory) { require(output.mkdirs() || output.isDirectory) { "Could not create folder" } }
                else { output.parentFile?.mkdirs(); require(!output.exists()) { "Duplicate archive entry" }; checkSpace(entry.size); output.outputStream().use { LocalFiles.copy(stream,it,{checkSpace(0x10000)}) } }
                stream.closeEntry()
            }
        }
        require(count > 0) { "No extractable entries found" }
    }
    private fun seven(args: List<String>, cwd: File, password: ByteArray = req.password, requireEncrypted: Boolean = false):Long {
        Jobs.check(); val binary = File(context.applicationInfo.nativeLibraryDir,"lib7zz.so")
        require(binary.canExecute()) { "7-Zip engine is unavailable on this device" }
        val proc = ProcessBuilder(listOf(binary.absolutePath)+args).directory(cwd).redirectErrorStream(true).start()
        Jobs.process = proc
        try {
            try { proc.outputStream.use { out -> out.write(password); out.write(10); out.flush() } } catch (_: IOException) { }
            val listing=if(requireEncrypted)ArchiveMetadata()else null
            val partialLine=StringBuilder()
            val tail = StringBuilder(); val buffer = CharArray(2048)
            proc.inputStream.reader(Charsets.UTF_8).use { reader ->
                while (true) { Jobs.check(); val n = reader.read(buffer); if (n < 0) break; val chunk = String(buffer,0,n); tail.append(chunk); if (tail.length > 4096) tail.delete(0,tail.length-4096); Regex("(\\d{1,3})%").findAll(chunk).lastOrNull()?.groupValues?.get(1)?.toIntOrNull()?.let { if(it in 0..100) status("Processing 7-Zip archive", "Protecting selected data",it) }
                    if(requireEncrypted){
                        for(char in chunk){if(char=='\n'){
                            val line=partialLine.toString().trimEnd('\r');partialLine.setLength(0)
                            listing?.accept(line)
                        }else{require(partialLine.length<32768){"Unsupported archive metadata"};partialLine.append(char)}}
                    }
                }
            }
            val code = proc.waitFor(); Jobs.check()
            if (code != 0) throw IOException(if (tail.contains("Wrong password",true)) "Incorrect password or damaged archive" else if(tail.contains("No space",true)) "Not enough free space" else "7-Zip could not complete this operation (code $code)")
            if(partialLine.isNotEmpty())listing?.accept(partialLine.toString().trimEnd('\r'))
            return listing?.finish()?:0L
        } finally { Jobs.process = null; if(proc.isAlive) proc.destroyForcibly() }
    }
    private fun format(item: SelectedFile): Format = LocalFiles.archiveFormat(context,item.uri)
    private fun verify(file: File, format: Format, password: ByteArray = req.password):Long {
        status("Verifying encryption", if(format==Format.AGE)"Checking password and authenticated payload" else "Checking 7-Zip password and archive integrity")
        if (format == Format.AGE) {file.inputStream().use { AgeCodec.decrypt(it, object : OutputStream() { override fun write(b: Int) {} ; override fun write(b: ByteArray, off: Int, len: Int) {} },password) { Jobs.check() } };return 0}
        else { val size=seven(listOf("l","-t7z","-slt","--",file.absolutePath),workspace,password,true); seven(listOf("t","-t7z","-bsp1","--",file.absolutePath),workspace,password);return size }
    }
    private fun publish(file: File): String {
        Jobs.check()
        if (req.destination != null) { status("Exporting", "Writing and verifying the destination copy"); LocalFiles.exportTree(context,req.destination,file);publishedCopies++ }
        if (req.keepVaultCopy || req.destination == null) {
            val dest = LocalFiles.unique(LocalFiles.vault(context),file.name)
            if (!file.renameTo(dest)) {
                val pending=File(LocalFiles.vault(context),".pending-${UUID.randomUUID()}")
                try { file.inputStream().use { input -> pending.outputStream().use { LocalFiles.copy(input,it) } };require(MessageDigest.isEqual(file.inputStream().use{LocalFiles.digest(it)},pending.inputStream().use{LocalFiles.digest(it)})){"Private copy verification failed"};require(pending.renameTo(dest)){"Unable to publish verified archive"} }
                finally { pending.delete() }
            }
            publishedCopies++
            return dest.name
        }
        return file.name
    }
    private fun encryptGroup(group: List<SelectedFile>, index: Int): String {
        val suffix = if(req.format == Format.AGE) ".age" else ".7z"
        val custom=req.outputName?.takeIf{it.isNotBlank() && (req.combine||req.files.size==1)}?.let{val name=LocalFiles.checkedName(it);val suffixes=listOf(".zip.age",".age",".7z");name.dropLast(suffixes.firstOrNull{name.endsWith(it,true)}?.length?:0).also{base->LocalFiles.checkedName(base)}}
        val base = custom ?: if(req.concealName) "Encrypted-${UUID.randomUUID().toString().take(8)}" else if(group.size == 1) LocalFiles.checkedName(group[0].name) else "Encrypted selection-${System.currentTimeMillis()}"
        val direct = req.format == Format.AGE && group.size == 1 && !group[0].directory && !req.compress && !req.concealName && custom==null
        val proposed=base + (if(req.format == Format.AGE && !direct) ".zip" else "") + suffix
        require(LocalFiles.safeName(proposed)==proposed && (direct.not() || LocalFiles.safeName(group[0].name)==group[0].name)){"The archive name is too long or unsupported. Choose a shorter name or select a shorter-named source."}
        val archive = LocalFiles.unique(workspace,proposed)
        val work = File(workspace,"input-$index").apply { mkdir() }
        status("Encrypting", "${index+1}: $base")
        if (direct) {
            checkSpace(group[0].size)
            var done = 0L; val total = group[0].size;val started=SystemClock.elapsedRealtime();val sourceDigest=MessageDigest.getInstance("SHA-256")
            LocalFiles.read(context,group[0].uri).use { src -> archive.outputStream().use { out -> AgeCodec.encrypt(java.security.DigestInputStream(src,sourceDigest),out,req.password) { n -> Jobs.check(); done += n; if(done%(1024*1024)<n)checkSpace(65536);val seconds=(SystemClock.elapsedRealtime()-started).coerceAtLeast(1000)/1000.0;val speed=done/seconds;val eta=if(total>done&&speed>0)" · ~${((total-done)/speed).toLong()} s left" else "";status("Encrypting", "${done/(1024*1024)} MB · %.1f MB/s$eta".format(java.util.Locale.UK,speed/(1024*1024)),if(total>0) ((done*100/total).coerceIn(0,100)).toInt() else -1) } } }
            require(total<0 || done==total){"The selected file changed size while being read. Select it again when it is stable."}
            LocalFiles.checkSourceDigest(context,group[0].uri,sourceDigest.digest())
        } else {
            group.forEach { stage(it,work) }
            checkSpace(work.walkTopDown().filter{it.isFile}.sumOf{it.length()})
            if(req.format==Format.SEVEN_Z)require(work.walkTopDown().any{it.isFile&&it.length()>0}){"This selection contains no non-empty files. Choose age to protect empty files and folders; 7-Zip cannot verify password-protected file data here."}
            if(req.format == Format.SEVEN_Z) seven(listOf("a","-t7z","-p","-mhe=${if(req.concealName) "on" else "off"}","-mx=${if(req.compress) 5 else 0}","-bsp1","-y","--",archive.absolutePath,"."),work)
            else {
                val zip = File(workspace,"payload-$index.zip"); zip(work,zip)
                zip.inputStream().use { input -> archive.outputStream().use { output -> AgeCodec.encrypt(input,output,req.password) { Jobs.check() } } }; zip.delete()
            }
        }
        if (req.verify) verify(archive,req.format)
        val published = publish(archive); if(!LocalFiles.cleanPrivateTree(work))Jobs.cleanupWarning=true; return published
    }
    private fun decryptOrVerify(item: SelectedFile, index: Int) {
        val f = format(item)
        if(req.mode == Mode.VERIFY && f == Format.AGE) { LocalFiles.read(context,item.uri).use { AgeCodec.decrypt(it,object : OutputStream(){ override fun write(b:Int){}; override fun write(b:ByteArray,off:Int,len:Int){} },req.password) { Jobs.check() } }; return }
        val archive = File(workspace,"input-archive-$index"); checkSpace(item.size)
        LocalFiles.read(context,item.uri).use { i -> archive.outputStream().use { o -> LocalFiles.copy(i,o) } }
        if(req.mode == Mode.VERIFY) { verify(archive,f); return }
        val destination = req.destination ?: throw IOException("Choose a destination first")
        val safe=LocalFiles.checkedName(item.name);val suffix=if(f==Format.AGE)".age" else ".7z";val base = LocalFiles.checkedName((if(safe.endsWith(suffix,true))safe.dropLast(suffix.length)else safe).ifBlank { "Decrypted file" })
        val dir = File(workspace,"decrypted-$index").apply { mkdir() }
        status("Decrypting", "Authenticating and preparing output")
        if (f == Format.AGE) {
            val plain = File(dir,base)
            checkSpace(archive.length())
            archive.inputStream().use { input -> plain.outputStream().use { output -> AgeCodec.decrypt(input,output,req.password) { Jobs.check();checkSpace(65536) } } }
            if(req.extractAgeArchive) {
                val folderName=if(base.endsWith(".zip",true))base.dropLast(4).ifBlank { "Decrypted files" } else "Decrypted files"
                val folder = LocalFiles.unique(dir,folderName).apply { require(mkdir()){ "Unable to create the extraction folder" } }; unzip(plain,folder); plain.delete(); LocalFiles.exportTree(context,destination,folder)
            } else LocalFiles.exportTree(context,destination,plain)
        } else {
            val unpacked=verify(archive,f);checkSpace(unpacked)
            val folder = File(dir,base).apply { mkdir() }
            seven(listOf("x","-t7z","-bsp1","-y","-aos","-o${folder.absolutePath}","--",archive.absolutePath),workspace)
            val root = folder.canonicalFile.path + File.separator
            var count = 0
            folder.walkTopDown().forEach { require(++count <= 20001 && !Files.isSymbolicLink(it.toPath()) && (it == folder || it.canonicalPath.startsWith(root))) { "Unsafe archive structure" } }
            LocalFiles.exportTree(context,destination,folder)
        }
        if(!LocalFiles.cleanPrivateTree(dir))Jobs.cleanupWarning=true; archive.delete()
    }
    private fun rekey(item: SelectedFile) {
        val newPassword=req.newPassword ?: error("New password is missing")
        val format=format(item)
        val original=File(workspace,"original-archive");checkSpace(item.size)
        LocalFiles.read(context,item.uri).use { input -> original.outputStream().use { LocalFiles.copy(input,it) } }
        val ending=if(format==Format.SEVEN_Z) ".7z" else if(item.name.endsWith(".zip.age",true)) ".zip.age" else ".age"
        val base=LocalFiles.checkedName(item.name).let{if(it.endsWith(ending,true))it.dropLast(ending.length) else it}
        val result=File(workspace,LocalFiles.checkedName("$base (new password)$ending"))
        status("Changing password", "Preparing a separate encrypted copy")
        if(format==Format.AGE){
            val plain=File(workspace,"plain-payload")
            checkSpace(original.length())
            original.inputStream().use{input->plain.outputStream().use{out->AgeCodec.decrypt(input,out,req.password){Jobs.check();checkSpace(65536)}}}
            checkSpace(plain.length())
            plain.inputStream().use{input->result.outputStream().use{out->AgeCodec.encrypt(input,out,newPassword){Jobs.check();checkSpace(65536)}}}
            plain.delete()
        }else{
            val unpacked=verify(original,format);checkSpace(unpacked)
            val folder=File(workspace,"contents").apply{mkdir()}
            seven(listOf("x","-t7z","-y","-aos","-o${folder.absolutePath}","--",original.absolutePath),workspace)
            val root=folder.canonicalPath+File.separator
            folder.walkTopDown().forEach{require(!Files.isSymbolicLink(it.toPath())&&(it==folder||it.canonicalPath.startsWith(root))){"Unsupported archive structure"}}
            checkSpace(unpacked)
            seven(listOf("a","-t7z","-p","-mhe=${if(req.concealName)"on" else "off"}","-mx=${if(req.compress)5 else 0}","-bsp1","-y","--",result.absolutePath,"."),folder,newPassword)
        }
        verify(result,format,newPassword);publish(result)
    }
    fun run(): JobState {
        try {
            Jobs.check(); require(req.files.isNotEmpty()) { "Select at least one file" }
            when(req.mode) {
                Mode.ENCRYPT -> { val groups = if(req.combine) listOf(req.files) else req.files.map{listOf(it)}; groups.forEachIndexed { i, g -> encryptGroup(g,i);completedUnits++ } }
                Mode.REKEY -> { require(req.files.size==1);rekey(req.files.single());completedUnits++ }
                else -> req.files.forEachIndexed { i, file -> decryptOrVerify(file,i);completedUnits++ }
            }
            return JobState(false,"${when(req.mode){Mode.ENCRYPT -> "Encryption"; Mode.DECRYPT -> "Decryption"; Mode.VERIFY -> "Verification"; Mode.REKEY -> "Password change"}} complete",
                if(req.mode == Mode.ENCRYPT) { val note=if(req.verify)"Archive integrity checked." else "Archive verification skipped by choice."; "Encrypted copies saved. $note Original files remain unchanged."+(if(!req.retainOriginals)" Check your backup before removing originals yourself." else "") } else if(req.mode == Mode.VERIFY) "Password and format-specific archive integrity checks passed." else if(req.mode==Mode.REKEY) "Verified copy with the new password saved. Original archive remains unchanged." else "Files written to your chosen folder and read back for copy verification.",100,true,System.currentTimeMillis())
        } catch (e: Exception) { val partial=if(completedUnits>0||publishedCopies>0)" $completedUnits selections completed; $publishedCopies encrypted copies saved." else "";return JobState(false,if(Jobs.cancelled) "Cancelled" else "Could not complete",(if(Jobs.cancelled) "Original files are unchanged. Check the destination for incomplete copies." else (when(e){ is org.bouncycastle.crypto.InvalidCipherTextException -> "Incorrect password or damaged encrypted file."; else -> e.message?.take(230) ?: "The operation failed."}))+partial,-1,false,System.currentTimeMillis()) }
        catch (_: OutOfMemoryError) { return JobState(false,"Could not complete","Not enough memory for this password work factor. Try the file on a device with more memory.",-1,false,System.currentTimeMillis()) }
        finally { req.wipePasswords(); if(!LocalFiles.cleanPrivateTree(workspace))Jobs.cleanupWarning=true }
    }
}

class EncryptionService : Service() {
    private val channel = "encryptit_progress"
    private val quietChannel="encryptit_required_task"
    private val completionChannel="encryptit_completion"
    private val notificationId = 1001
    private lateinit var manager: NotificationManager
    @Volatile private var workerActive=false
    private val main=Handler(Looper.getMainLooper())
    override fun onBind(intent: Intent?): IBinder? = null
    private fun notification(state: JobState): Notification {
        val pending = PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val cancel = PendingIntent.getService(this,1,Intent(this,EncryptionService::class.java).setAction("cancel"),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val showProgress=getSharedPreferences("preferences",MODE_PRIVATE).getBoolean("progressNotifications",true)
        val builder = Notification.Builder(this,if(!state.running)completionChannel else if(showProgress)channel else quietChannel).setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle(if(state.running&&!showProgress)"EncryptIt is working" else state.title).setContentText("EncryptIt • Private operation").setContentIntent(pending).setOnlyAlertOnce(true).setOngoing(state.running).setVisibility(Notification.VISIBILITY_SECRET)
        if(state.running){if(showProgress)builder.setProgress(100,state.percent.coerceAtLeast(0),state.percent<0);builder.addAction(Notification.Action.Builder(null,"Cancel",cancel).build())}
        return builder.build()
    }
    override fun onCreate() { super.onCreate(); manager = getSystemService(NotificationManager::class.java);manager.createNotificationChannel(NotificationChannel(channel,"Private task progress",NotificationManager.IMPORTANCE_LOW));manager.createNotificationChannel(NotificationChannel(quietChannel,"Required task indicator",NotificationManager.IMPORTANCE_MIN));manager.createNotificationChannel(NotificationChannel(completionChannel,"Task completion",NotificationManager.IMPORTANCE_LOW)) }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if(intent?.action == "cancel") { if(workerActive)Jobs.stop() else stopSelf(); return START_NOT_STICKY }
        if(workerActive)return START_NOT_STICKY
        val req = Jobs.request ?: run { stopSelf(); return START_NOT_STICKY }
        Jobs.request = null
        try{startForeground(notificationId,notification(Jobs.state))}catch(e:Exception){req.wipePasswords();Jobs.state=JobState(false,"Could not start",e.message?:"Android could not start the task",completedAt=System.currentTimeMillis());stopSelf();return START_NOT_STICKY}
        workerActive=true
        Thread {
            var lastNotify = 0L
            val result = try{TaskEngine(this,req) { state -> Jobs.state = state; val now = SystemClock.elapsedRealtime(); if(now-lastNotify>350 && getSharedPreferences("preferences",MODE_PRIVATE).getBoolean("progressNotifications",true)){ runCatching { manager.notify(notificationId,notification(state)) }; lastNotify=now } }.run()}catch(e:Throwable){req.wipePasswords();JobState(false,"Could not complete",e.message?:"The operation ended unexpectedly",completedAt=System.currentTimeMillis())}
            val prefs = getSharedPreferences("preferences",MODE_PRIVATE)
            if(prefs.getBoolean("history",false)) { val existing = prefs.getString("events", "") ?: ""; val date = java.text.SimpleDateFormat("dd/MM/yyyy HH:mm",java.util.Locale.UK).format(java.util.Date()); prefs.edit().putString("events", ("$date · ${result.title}\n"+existing).take(3000)).apply() }
            main.post{stopForeground(STOP_FOREGROUND_REMOVE);if(prefs.getBoolean("notifications",true))runCatching{manager.notify(notificationId+1,notification(result))};workerActive=false;stopSelf();Jobs.state=result}
        }.start()
        return START_NOT_STICKY
    }
    override fun onTimeout(startId:Int,fgsType:Int){Jobs.stop();stopSelf(startId)}
    override fun onDestroy(){if(workerActive)Jobs.stop();super.onDestroy()}
}
