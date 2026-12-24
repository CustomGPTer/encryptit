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
import java.security.DigestInputStream

data class SelectedFile(val uri: Uri, val name: String, val directory: Boolean = false, val size: Long = -1, val modified: Long = 0, val shared: Boolean = false)
enum class Mode { ENCRYPT, DECRYPT, VERIFY, REKEY }
enum class Format { AGE, SEVEN_Z }
data class TaskRequest(val mode: Mode, val files: List<SelectedFile>, val password: ByteArray,
    val format: Format = Format.AGE, val compress: Boolean = false, val concealName: Boolean = false,
    val combine: Boolean = true, val verify: Boolean = true, val retainOriginals: Boolean = true,
    val destination: Uri? = null, val keepVaultCopy: Boolean = true, val extractAgeArchive: Boolean = false,
    val newPassword: ByteArray? = null, val outputName: String? = null) {
    fun wipePasswords(){password.fill(0);newPassword?.fill(0)}
}

/** What the user needs to check and remove their own originals after a job. Held in memory only, never saved. */
class OriginalsGuide(val originals: List<SelectedFile>, val privateCopies: List<String>, val exported: Boolean, val verified: Boolean) {
    /** Names of private copies that have since passed a check. */
    val tested: MutableSet<String> = java.util.Collections.synchronizedSet(mutableSetOf())
}
class NoSpaceException : IOException("Not enough free storage for this job. Free some space and try again.")

data class JobState(val running: Boolean = false, val title: String = "Ready", val detail: String = "", val percent: Int = -1, val success: Boolean = false, val completedAt: Long = 0)

object Jobs {
    @Volatile var state = JobState()
    @Volatile var cancelled = false
    @Volatile var process: java.lang.Process? = null
    @Volatile var request: TaskRequest? = null
    @Volatile var maintenance = false
    @Volatile var auxiliary = false
    @Volatile var cleanupWarning = false
    @Volatile var interrupted: String? = null
    @Volatile var guide: OriginalsGuide? = null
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
    const val MAX_ENTRIES = 100000
    const val MAX_ENTRIES_TEXT = "100,000"
    /** Working files. Not the cache folder: Android may empty that while a job is running. */
    fun workRoot(context: Context) = File(context.noBackupFilesDir, "encryptit-tasks")
    /** Where versions up to 1.0.6 kept working files. Only ever cleaned. */
    fun oldWorkRoot(context: Context) = File(context.cacheDir, "encryptit-tasks")
    fun cleanPrivateTree(file: File):Boolean {
        return runCatching {
            if (Files.isSymbolicLink(file.toPath())) return@runCatching file.delete()
            var ok=true;file.listFiles()?.forEach { if(!cleanPrivateTree(it))ok=false }
            (file.delete()||!file.exists())&&ok
        }.getOrDefault(false)
    }
    fun vault(context: Context) = File(context.filesDir, "vault").apply { mkdirs() }
    fun display(context: Context, uri: Uri, directory: Boolean = false): SelectedFile {
        if (uri.scheme == "file") { val f = File(uri.path ?: error("Missing file")); return SelectedFile(uri, f.name, f.isDirectory, f.length(), f.lastModified()) }
        var name = if (directory) "Selected folder" else "Selected file"
        var size = -1L
        val document = if (directory) DocumentsContract.buildDocumentUriUsingTree(uri, DocumentsContract.getTreeDocumentId(uri)) else uri
        context.contentResolver.query(document, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) { val n = c.getColumnIndex(OpenableColumns.DISPLAY_NAME); if (n >= 0 && !c.isNull(n)) name = c.getString(n)
                val s = c.getColumnIndex(OpenableColumns.SIZE); if (s >= 0 && !c.isNull(s)) size = c.getLong(s) }
        }
        val modified = if (DocumentsContract.isDocumentUri(context, document)) runCatching {
            context.contentResolver.query(document, arrayOf(DocumentsContract.Document.COLUMN_LAST_MODIFIED), null, null, null)?.use { if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else 0L }
        }.getOrNull() ?: 0L else 0L
        return SelectedFile(uri, name, directory, size, modified)
    }
    private val archiveEndings = listOf(".zip.age", ".age", ".7z")
    private fun bytes(text: String) = text.toByteArray(Charsets.UTF_8).size
    private fun ending(name: String) = archiveEndings.firstOrNull { name.endsWith(it, true) }?.let { name.takeLast(it.length) } ?: ""
    /** Splits off a real file extension: "report.pdf" to "report" and ".pdf". */
    private fun extension(name: String): String = Regex("^.+?((?:\\.tar)?\\.[A-Za-z0-9]{1,8})$").find(name)?.groupValues?.get(1) ?: ""
    private fun fit(stem: String, rest: String, limit: Int): String {
        var short = stem
        while (short.isNotEmpty() && bytes(short) + bytes(rest) > limit) short = short.dropLast(if (short.length > 1 && short.last().isLowSurrogate() && short[short.lastIndex - 1].isHighSurrogate()) 2 else 1)
        return short + rest
    }
    /** A name any Android storage can hold. Unsupported characters become "_" and long names are shortened, keeping the extension. */
    fun safeName(name: String, limit: Int = 200): String {
        val clean = name.replace(Regex("[\\\\/\\u0000-\\u001F\\u007F]"), "_").let { if (it.isBlank() || it == "." || it == "..") "File" else it }
        val outer = ending(clean); val inner = clean.dropLast(outer.length); val extension = extension(inner)
        return fit(inner.dropLast(extension.length), extension + outer, limit)
    }
    /** The name of an item inside an archive. Storage allows 255 bytes, so real names are kept as they are. */
    fun innerName(name: String) = safeName(name, 255)
    /** Adds a tag such as " (2)". For a single age file it goes before the original extension, which is what names the restored file. */
    fun tagged(name: String, tag: String): String {
        val outer = ending(name); val inner = name.dropLast(outer.length)
        val extension = if (outer.equals(".age", true)) extension(inner) else ""
        return fit(inner.dropLast(extension.length), tag + extension + outer, 200)
    }
    /** The name to restore an archive under, putting back an extension that a "(2)" or "(new password)" was added after. */
    fun restoredName(archive: String, format: Format): String {
        val counted = Regex("^(.*)\\.(?:age|7z)((?: \\(\\d+\\))+)$", RegexOption.IGNORE_CASE).find(archive)
        val base = if (counted != null) counted.groupValues[1] + counted.groupValues[2] else archive.replace(Regex(if (format == Format.AGE) "\\.age$" else "\\.7z$", RegexOption.IGNORE_CASE), "")
        val moved = if (format == Format.AGE) Regex("^(.+?)((?:\\.tar)?\\.[A-Za-z0-9]{1,8})((?: \\((?:\\d+|new password)\\))+)$").find(base)?.let { it.groupValues[1] + it.groupValues[3] + it.groupValues[2] } ?: base else base
        return innerName(moved.ifBlank { "Decrypted file" })
    }
    fun unique(dir: File, proposed: String): File {
        val name = safeName(proposed); var candidate = File(dir, name); var number = 2
        while (candidate.exists()) { candidate = File(dir, tagged(name, " ($number)")); number++ }
        return candidate
    }
    /** For a name typed by the user: accepted only if it can be used exactly as typed. */
    fun checkedName(name:String):String {
        require(safeName(name)==name){"The name is too long or unsupported. Choose a shorter supported name; originals are unchanged."}
        return name
    }
    /** The typed archive name without an archive ending, or null if it cannot be used. */
    fun archiveBase(typed: String): String? = typed.trim().let { it.dropLast(ending(it).length) }.takeIf { it.isNotBlank() && runCatching { checkedName(it) }.isSuccess }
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
            else->throw IOException("EncryptIt opens password-encrypted .age and .7z files. This file is neither, or it is an age file type that EncryptIt does not support.")
        }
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
        val projection = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        context.contentResolver.query(children, projection, null, null, null)?.use { c -> while (c.moveToNext()) {
            Jobs.check(); val childId = c.getString(0); val mime = c.getString(2); result.add(SelectedFile(DocumentsContract.buildDocumentUriUsingTree(tree, childId), c.getString(1) ?: "File", mime == DocumentsContract.Document.MIME_TYPE_DIR, if(c.isNull(3)) -1 else c.getLong(3), if(c.columnCount<5||c.isNull(4)) 0 else c.getLong(4)))
            require(result.size <= MAX_ENTRIES) { "This folder holds more than $MAX_ENTRIES_TEXT items, which is the most EncryptIt can handle in one job." }
        } } ?: throw IOException("The selected storage is unavailable")
        return result
    }
    /** File types whose extension Android keeps in place when it numbers a second copy. */
    fun archiveType(name: String) = if (name.endsWith(".7z",true)) "application/x-7z-compressed" else "application/octet-stream"
    private fun create(context: Context, parent: Uri, mime: String, name: String): Uri =
        DocumentsContract.createDocument(context.contentResolver, parent, mime, name.replace(':','_')) ?: throw IOException("The chosen folder did not accept a new ${if(mime==DocumentsContract.Document.MIME_TYPE_DIR)"folder" else "file"}.")
    private fun canRename(context: Context, document: Uri) = runCatching {
        context.contentResolver.query(document, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null)?.use { it.moveToFirst() && it.getInt(0) and DocumentsContract.Document.FLAG_SUPPORTS_RENAME != 0 }
    }.getOrNull() ?: false
    /** Runs a write, removing the new document if it fails so that only complete files are left behind. */
    private fun <T> orRemove(context: Context, document: Uri, write: () -> T): T = try { write() } catch (error: Exception) {
        if(!runCatching { DocumentsContract.deleteDocument(context.contentResolver, document) }.getOrDefault(false)) throw IOException("An incomplete copy may remain in the chosen folder. Check it and remove only the incomplete copy yourself.",error)
        throw error
    }
    private fun write(context: Context, file: File, document: Uri) {
        file.inputStream().use { input -> context.contentResolver.openOutputStream(document, "w")?.use { out -> copy(input, out) } ?: throw IOException("The chosen folder could not be written to.") }
        verifyCopy(context, file, document)
    }
    /** Writes as "name.part" and renames when complete, so a file with its proper name is always a whole one. */
    fun exportFile(context: Context, parent: Uri, file: File, viaPart: Boolean = true) {
        Jobs.check(); require(!Files.isSymbolicLink(file.toPath())) { "Symbolic links cannot be exported" }
        if (viaPart) {
            val part = create(context, parent, "application/octet-stream", "${safeName(file.name,240)}.part")
            if (!canRename(context, part)) runCatching { DocumentsContract.deleteDocument(context.contentResolver, part) }
            else {
                orRemove(context, part) { write(context, file, part) }
                if (runCatching { DocumentsContract.renameDocument(context.contentResolver, part, file.name.replace(':','_')) }.getOrNull() != null) return
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, part) }
            }
        }
        val mime = if (ending(file.name).isNotEmpty()) archiveType(file.name) else android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(file.extension.lowercase()) ?: "application/octet-stream"
        val document = create(context, parent, mime, file.name)
        orRemove(context, document) { write(context, file, document) }
    }
    /** Exports a file, or a folder that must hold exactly [expected] files. Calls [onFile] with the number written so far. */
    fun exportTree(context: Context, tree: Uri, source: File, expected: Int = 1, note: (String) -> Unit = {}, onFile: (Int) -> Unit = {}) {
        val root = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        if (!source.isDirectory) { exportFile(context,root,source); return }
        var written = 0
        fun visit(folder: File, into: Uri, depth: Int) {
            require(depth < 100) { "The folders are nested too deeply." }
            (folder.listFiles() ?: throw IOException("A working folder could not be read.")).forEach { child ->
                Jobs.check(); require(!Files.isSymbolicLink(child.toPath())) { "Unsupported archive structure" }
                if (child.isDirectory) visit(child, create(context, into, DocumentsContract.Document.MIME_TYPE_DIR, child.name), depth+1)
                else { exportFile(context, into, child, false); written++; onFile(written) }
            }
        }
        var top = create(context, root, DocumentsContract.Document.MIME_TYPE_DIR, "${safeName(source.name,240)}.part")
        val rename = canRename(context, top)
        if (!rename) { runCatching { DocumentsContract.deleteDocument(context.contentResolver, top) }; top = create(context, root, DocumentsContract.Document.MIME_TYPE_DIR, source.name) }
        orRemove(context, top) { visit(source, top, 0); if (written != expected) throw IOException("Only $written of $expected files could be written, so none were kept. Free some storage and try again.") }
        if (rename && runCatching { DocumentsContract.renameDocument(context.contentResolver, top, source.name.replace(':','_')) }.getOrNull() == null)
            note("The folder could not be renamed, so it ends in \".part\". Its files are complete.")
    }
}

class TaskEngine(private val context: Context, private val req: TaskRequest, private val update: (JobState) -> Unit) {
    private val workspace = File(LocalFiles.workRoot(context), UUID.randomUUID().toString()).apply { mkdirs() }
    private var copied = 0L
    private var entries = 0
    private var completedUnits=0
    private var publishedCopies=0
    private var lastAllocationCheck=0L
    private var cachedAllocatable=Long.MAX_VALUE
    /** Everything that must end up in the archive: path to size, or -1 for a folder. */
    private val staged = linkedMapOf<String,Long>()
    private val notes = linkedSetOf<String>()
    private val failures = mutableListOf<Pair<String,String>>()
    private val privateCopies = mutableListOf<String>()
    private fun status(title: String, detail: String, percent: Int = -1) = update(JobState(true,title,detail,percent))
    private fun checkSpace(n: Long) {
        val usable=workspace.usableSpace
        val now=SystemClock.elapsedRealtime();if(now-lastAllocationCheck>2000||lastAllocationCheck==0L){cachedAllocatable=runCatching{val manager=context.getSystemService(StorageManager::class.java);manager.getAllocatableBytes(manager.getUuidForPath(workspace))}.getOrDefault(usable);lastAllocationCheck=now}
        if(n>0 && n>minOf(usable,cachedAllocatable)-32L*1024*1024)throw NoSpaceException()
    }
    /** Counts bytes and reports them about once a megabyte. */
    private fun progress(title: String, total: Long): (Long) -> Unit {
        var done=0L;var reported=0L;val started=SystemClock.elapsedRealtime()
        return { n ->
            Jobs.check(); done+=n
            if(done-reported>=1024*1024 || done==n) {
                reported=done
                val seconds=(SystemClock.elapsedRealtime()-started).coerceAtLeast(1000)/1000.0;val speed=done/seconds
                val left=if(total>done&&speed>0)" · ~${((total-done)/speed).toLong()} s left" else ""
                status(title,"%d MB · %.1f MB/s".format(java.util.Locale.UK,done/(1024*1024),speed/(1024*1024))+left,if(total>0)((done*100/total).coerceIn(0,100)).toInt() else -1)
            }
        }
    }
    /** Opens a selected item, naming it if that fails. */
    private fun open(item: SelectedFile): InputStream = try { LocalFiles.read(context,item.uri) }
        catch(error: SecurityException) { throw IOException("\"${item.name.take(80)}\" can no longer be read. The app it came from has withdrawn access. Select or share it again.",error) }
        catch(error: IOException) { throw IOException("\"${item.name.take(80)}\" could not be opened. It may have been moved, deleted or disconnected.",error) }
    private fun missing(path: String): Nothing = throw IOException("\"${path.substringAfterLast('/').take(80)}\" did not reach the archive, so nothing was saved. Free some storage and try again.")
    private fun stage(item: SelectedFile, target: File, path: String = "", tree: Uri? = null, depth: Int = 0) {
        Jobs.check(); require(depth < 90) { "The folders are nested too deeply." }; require(++entries <= LocalFiles.MAX_ENTRIES) { "This selection holds more than ${LocalFiles.MAX_ENTRIES_TEXT} items, which is the most EncryptIt can handle in one job." }
        val name = LocalFiles.innerName(item.name)
        if(name!=item.name)notes.add("Some names held characters that archives do not allow, or were too long, and were adjusted.")
        val output = File(target,name); val key = path+name
        require(!output.exists()){ "Two selected items are both called \"${name.take(80)}\". Encrypt them separately to keep both names." }
        if (item.directory) {
            if (!output.mkdir()) throw IOException("Unable to create temporary folder")
            staged[key] = -1L
            val rootTree = tree ?: item.uri
            val id = if(tree == null) DocumentsContract.getTreeDocumentId(item.uri) else DocumentsContract.getDocumentId(item.uri)
            LocalFiles.childDocs(context,rootTree,id).forEach { stage(it,output,"$key/",rootTree,depth+1) }
        } else {
            checkSpace(item.size)
            open(item).use { src -> output.outputStream().use { out -> LocalFiles.copy(src,out,{ n -> copied += n; if (copied % (1024*1024) < n){checkSpace(1024L*1024);status("Preparing selected files", "${copied / (1024*1024)} MB copied")} }) } }
            require(item.size<0 || output.length()==item.size){"\"${name.take(80)}\" changed size while being read. Select it again when it is stable."}
            LocalFiles.checkSourceDigest(context,item.uri,output.inputStream().use{LocalFiles.digest(it)})
            staged[key] = output.length()
        }
        if (item.modified > 0) output.setLastModified(item.modified)
    }
    /** Built from the list of selected files, not from what is on disk, so a file that has gone missing stops the job. */
    private fun zip(source: File, target: File) {
        val total=staged.values.sumOf{it.coerceAtLeast(0)};val report=progress("Packing selected files",total)
        ZipOutputStream(BufferedOutputStream(target.outputStream())).use { out ->
            out.setLevel(if(req.compress) 6 else 0)
            for ((path,size) in staged) {
                Jobs.check(); val file=File(source,path)
                if (size<0) { if(!file.isDirectory)missing(path); out.putNextEntry(ZipEntry("$path/").apply{time=file.lastModified()}); out.closeEntry(); continue }
                if (!file.isFile || Files.isSymbolicLink(file.toPath())) missing(path)
                out.putNextEntry(ZipEntry(path).apply{time=file.lastModified()}); var written=0L
                file.inputStream().use { LocalFiles.copy(it,out,{ n -> written+=n; checkSpace(65536); report(n) }) }; out.closeEntry()
                if (written!=size) missing(path)
            }
        }
    }
    private fun unzip(source: File, target: File) {
        val base = target.canonicalFile
        var count = 0
        ZipInputStream(BufferedInputStream(source.inputStream())).use { stream ->
            while (true) {
                Jobs.check(); val entry = stream.nextEntry ?: break
                require(++count <= LocalFiles.MAX_ENTRIES) { "This archive holds more than ${LocalFiles.MAX_ENTRIES_TEXT} items, which is the most EncryptIt can open." }
                val name = entry.name
                require(!name.startsWith('/') && !name.contains('\\') && !name.contains('\u0000')) { "Unsafe archive path" }
                val output = File(base,name).canonicalFile
                require(output.path.startsWith(base.path + File.separator) && output != base) { "Unsafe archive path" }
                if (entry.isDirectory) { require(output.mkdirs() || output.isDirectory) { "Could not create folder" } }
                else { output.parentFile?.mkdirs(); require(!output.exists()) { "Duplicate archive entry" }; checkSpace(entry.size); output.outputStream().use { LocalFiles.copy(stream,it,{checkSpace(0x10000)}) } }
                stream.closeEntry()
            }
        }
        require(count > 0) { "This file is not a ZIP collection, so there is nothing to extract. Decrypt it again with \"Extract\" unticked." }
    }
    /** Files and folders below [folder], as path to size (-1 for a folder). Refuses links. */
    private fun contents(folder: File): LinkedHashMap<String,Long> {
        val found = linkedMapOf<String,Long>()
        fun visit(directory: File, path: String) { (directory.listFiles() ?: throw IOException("A working folder could not be read.")).forEach {
            Jobs.check(); require(!Files.isSymbolicLink(it.toPath())) { "Unsafe archive structure" }
            if(it.isDirectory){found[path+it.name]=-1L;visit(it,"$path${it.name}/")}else found[path+it.name]=it.length()
        } }
        visit(folder,""); return found
    }
    private fun seven(args: List<String>, cwd: File, title: String, detail: String, password: ByteArray = req.password, listing: ArchiveMetadata? = null) {
        Jobs.check(); val binary = File(context.applicationInfo.nativeLibraryDir,"lib7zz.so")
        require(binary.canExecute()) { "7-Zip engine is unavailable on this device" }
        status(title,detail)
        val proc = ProcessBuilder(listOf(binary.absolutePath)+args).directory(cwd).redirectErrorStream(true).start()
        Jobs.process = proc
        try {
            try { proc.outputStream.use { out -> out.write(password); out.write(10); out.flush() } } catch (_: IOException) { }
            val partialLine=StringBuilder()
            val tail = StringBuilder(); val buffer = CharArray(2048)
            proc.inputStream.reader(Charsets.UTF_8).use { reader ->
                while (true) { Jobs.check(); val n = reader.read(buffer); if (n < 0) break; val chunk = String(buffer,0,n); tail.append(chunk); if (tail.length > 4096) tail.delete(0,tail.length-4096)
                    if(listing==null) Regex("(\\d{1,3})%").findAll(chunk).lastOrNull()?.groupValues?.get(1)?.toIntOrNull()?.let { if(it in 0..100) status(title,detail,it) }
                    else for(char in chunk){if(char=='\n'){
                        val line=partialLine.toString().trimEnd('\r');partialLine.setLength(0)
                        listing.accept(line)
                    }else{require(partialLine.length<32768){"Unsupported archive metadata"};partialLine.append(char)}}
                }
            }
            val code = proc.waitFor(); Jobs.check()
            if (code != 0) { if(tail.contains("No space",true))throw NoSpaceException(); throw IOException(if (tail.contains("Wrong password",true)) "Incorrect password or damaged archive" else "7-Zip could not complete this operation (code $code)") }
            if(partialLine.isNotEmpty())listing?.accept(partialLine.toString().trimEnd('\r'))
            listing?.finish()
        } finally { Jobs.process = null; if(proc.isAlive) proc.destroyForcibly() }
    }
    private fun list(archive: File, password: ByteArray = req.password) = ArchiveMetadata().also { seven(listOf("l","-t7z","-slt","--",archive.absolutePath),workspace,"Checking archive","Reading the list of files",password,it) }
    private fun test(archive: File, password: ByteArray = req.password) = seven(listOf("t","-t7z","-bsp1","--",archive.absolutePath),workspace,"Checking archive","Checking 7-Zip password and archive integrity",password)
    private fun format(item: SelectedFile): Format = open(item).use{LocalFiles.identifyArchive(it)}
    /** Decrypts an age file without keeping the result, and returns the SHA-256 of what was inside. */
    private fun checkAge(input: InputStream, total: Long, password: ByteArray = req.password): ByteArray {
        val digest=MessageDigest.getInstance("SHA-256")
        AgeCodec.decrypt(input, object : OutputStream() { override fun write(b: Int) { digest.update(b.toByte()) } ; override fun write(b: ByteArray, off: Int, len: Int) { digest.update(b,off,len) } },password,progress("Checking archive",total))
        return digest.digest()
    }
    private fun same(expected: ByteArray, actual: ByteArray) = require(MessageDigest.isEqual(expected,actual)) { "The finished archive does not match the selected files, so nothing was saved. Try again." }
    /** The archive must hold every expected item, at its full size, and nothing else. */
    private fun complete(expected: Map<String,Long>, archived: Map<String,Long>) {
        expected.entries.firstOrNull { (path,size) -> archived[path]!=size }?.let { missing(it.key) }
        archived.keys.firstOrNull { it !in expected }?.let { throw IOException("The finished archive holds an unexpected item, so nothing was saved.") }
    }
    /** Saves the private copy first, so a failed export never costs the user a finished archive. */
    private fun publish(file: File) {
        Jobs.check(); var source=file; val vault=req.keepVaultCopy || req.destination == null
        if (vault) {
            val dest = LocalFiles.unique(LocalFiles.vault(context),file.name)
            if (!file.renameTo(dest)) {
                val pending=File(LocalFiles.vault(context),".pending-${UUID.randomUUID()}")
                try { file.inputStream().use { input -> pending.outputStream().use { LocalFiles.copy(input,it) } };require(MessageDigest.isEqual(file.inputStream().use{LocalFiles.digest(it)},pending.inputStream().use{LocalFiles.digest(it)})){"Private copy verification failed"};require(pending.renameTo(dest)){"Unable to publish verified archive"} }
                finally { pending.delete() }
            }
            publishedCopies++;privateCopies.add(dest.name);source=dest
        }
        if (req.destination != null) {
            status("Exporting", "Writing and checking the copy in your chosen folder")
            try { LocalFiles.exportTree(context,req.destination,source,note={notes.add(it)}) }
            catch(error: Exception) { if(vault && !Jobs.cancelled) throw IOException("The private copy was saved in Storage, but the export did not finish: ${plain(error)}",error); throw error }
            publishedCopies++
        }
    }
    private fun encryptGroup(group: List<SelectedFile>, index: Int) {
        staged.clear()
        val suffix = if(req.format == Format.AGE) ".age" else ".7z"
        val custom=req.outputName?.takeIf{req.combine||req.files.size==1}?.let{LocalFiles.archiveBase(it)}
        val base = custom ?: if(req.concealName) "Encrypted-${UUID.randomUUID().toString().take(8)}" else if(group.size == 1) LocalFiles.innerName(group[0].name) else "Encrypted selection-${System.currentTimeMillis()}"
        val direct = req.format == Format.AGE && group.size == 1 && !group[0].directory && !req.compress && !req.concealName && custom==null
        val wanted=base + (if(req.format == Format.AGE && !direct) ".zip" else "") + suffix; val proposed=LocalFiles.safeName(wanted)
        if(proposed!=wanted || (direct && base!=group[0].name))notes.add("The archive was saved as \"$proposed\", because the original name was too long or held unsupported characters.")
        val archive = LocalFiles.unique(workspace,proposed)
        val work = File(workspace,"input-$index").apply { mkdir() }
        val counter=if(!req.combine&&req.files.size>1)"${index+1} of ${req.files.size}: " else ""
        status("Encrypting", counter+base)
        if (direct) {
            val item=group[0];checkSpace(item.size)
            var done = 0L;val sourceDigest=MessageDigest.getInstance("SHA-256");val report=progress("Encrypting",item.size)
            open(item).use { src -> archive.outputStream().use { out -> AgeCodec.encrypt(DigestInputStream(src,sourceDigest),out,req.password) { n -> done += n; if(done%(1024*1024)<n)checkSpace(65536);report(n) } } }
            require(item.size<0 || done==item.size){"\"${item.name.take(80)}\" changed size while being read. Select it again when it is stable."}
            val expected=sourceDigest.digest();LocalFiles.checkSourceDigest(context,item.uri,expected)
            if(req.verify)same(expected,archive.inputStream().use{checkAge(it,archive.length())})
        } else {
            group.forEach { stage(it,work) }
            checkSpace(staged.values.sumOf{it.coerceAtLeast(0)})
            if(req.format==Format.SEVEN_Z){
                require(staged.values.any{it>0}){"This selection contains no non-empty files. Choose age to protect empty files and folders; 7-Zip cannot verify password-protected file data here."}
                seven(listOf("a","-t7z","-p","-mhe=${if(req.concealName) "on" else "off"}","-mx=${if(req.compress) 5 else 0}","-bsp1","-y","--",archive.absolutePath,"."),work,"Encrypting",counter+"Protecting ${staged.size} items")
                complete(staged,list(archive).entries)
                if(req.verify)test(archive)
            } else {
                val zip = File(workspace,"payload-$index.zip"); zip(work,zip); val expected=MessageDigest.getInstance("SHA-256")
                zip.inputStream().use { input -> archive.outputStream().use { output -> val report=progress("Encrypting",zip.length()); AgeCodec.encrypt(DigestInputStream(input,expected),output,req.password) { n -> checkSpace(65536);report(n) } } }; zip.delete()
                if(req.verify)same(expected.digest(),archive.inputStream().use{checkAge(it,archive.length())})
            }
        }
        publish(archive)
    }
    /** Extracts a 7-Zip archive and checks that every listed file arrived. Links are left out and mentioned. */
    private fun extractSeven(archive: File, folder: File) {
        val info=list(archive);test(archive);checkSpace(info.total)
        val skip=if(info.links.isEmpty())emptyList() else {
            val names=File(workspace,"links-${UUID.randomUUID()}.txt").apply{writeText(info.links.joinToString("\n"),Charsets.UTF_8)}
            notes.add("${info.links.size} link${if(info.links.size==1)" was" else "s were"} left out, because links are not safe to restore: ${info.links.take(3).joinToString{it.substringAfterLast('/').take(60)}}${if(info.links.size>3)" and more" else ""}.")
            listOf("-spd","-scsUTF-8","-x@${names.absolutePath}")
        }
        seven(listOf("x","-t7z","-bsp1","-y","-aos","-o${folder.absolutePath}")+skip+listOf("--",archive.absolutePath),workspace,"Decrypting","Restoring files")
        val found=contents(folder)
        info.entries.entries.firstOrNull{(path,size)->found[path]!=size}?.let{throw IOException("\"${it.key.substringAfterLast('/').take(80)}\" could not be restored, so nothing was saved. Free some storage and try again.")}
        require(found.all{(path,size)->size<0||path in info.entries}){"Unsafe archive structure"}
    }
    private fun decryptOrVerify(item: SelectedFile, index: Int) {
        val f = format(item)
        if(req.mode == Mode.VERIFY && f == Format.AGE) { status("Checking archive","Checking password and contents");open(item).use { checkAge(it,item.size) }; return }
        status(if(req.mode==Mode.VERIFY)"Checking archive" else "Decrypting","Preparing the archive")
        val archive = File(workspace,"input-archive-$index"); checkSpace(item.size)
        open(item).use { i -> archive.outputStream().use { o -> LocalFiles.copy(i,o,progress("Preparing archive",item.size)) } }
        if(req.mode == Mode.VERIFY) { list(archive);test(archive); return }
        val destination = req.destination ?: throw IOException("Choose a destination first")
        val base = LocalFiles.restoredName(item.name,f)
        val dir = File(workspace,"decrypted-$index").apply { mkdir() }
        var source: File
        if (f == Format.AGE) {
            source = File(dir,base)
            checkSpace(archive.length()); val report=progress("Decrypting",archive.length())
            archive.inputStream().use { input -> source.outputStream().use { output -> AgeCodec.decrypt(input,output,req.password) { n -> checkSpace(65536);report(n) } } }
            if(req.extractAgeArchive) {
                status("Decrypting","Extracting files")
                val folderName=if(base.endsWith(".zip",true))base.dropLast(4).ifBlank { "Decrypted files" } else "Decrypted files"
                val folder = File(workspace,"extracted-$index/$folderName").apply { require(mkdirs()){ "Unable to create the extraction folder" } }; unzip(source,folder); source.delete(); source=folder
            }
        } else source = File(dir,base).apply { mkdir();extractSeven(archive,this) }
        archive.delete(); val expected=if(source.isDirectory)contents(source).values.count{it>=0} else 1
        status("Saving files","Writing and checking files in your chosen folder")
        LocalFiles.exportTree(context,destination,source,expected,{notes.add(it)}){n->if(expected>0&&(n%10==0||n==expected))status("Saving files","$n of $expected files written",n*100/expected)}
    }
    private fun rekey(item: SelectedFile) {
        val newPassword=req.newPassword ?: error("New password is missing")
        val format=format(item);status("Changing password","Preparing a separate encrypted copy")
        val original=File(workspace,"original-archive");checkSpace(item.size)
        open(item).use { input -> original.outputStream().use { LocalFiles.copy(input,it,progress("Preparing archive",item.size)) } }
        val ending=if(format==Format.SEVEN_Z) ".7z" else ".age"
        val name=LocalFiles.innerName(item.name).let{if(it.endsWith(ending,true))it else LocalFiles.restoredName(it,format)+ending}
        val result=File(workspace,LocalFiles.tagged(LocalFiles.safeName(name)," (new password)"))
        if(format==Format.AGE){
            val plain=File(workspace,"plain-payload")
            checkSpace(original.length());val opening=progress("Decrypting",original.length())
            original.inputStream().use{input->plain.outputStream().use{out->AgeCodec.decrypt(input,out,req.password){n->checkSpace(65536);opening(n)}}}
            checkSpace(plain.length());val expected=MessageDigest.getInstance("SHA-256");val closing=progress("Encrypting with the new password",plain.length())
            plain.inputStream().use{input->result.outputStream().use{out->AgeCodec.encrypt(DigestInputStream(input,expected),out,newPassword){n->checkSpace(65536);closing(n)}}}
            plain.delete();same(expected.digest(),result.inputStream().use{checkAge(it,result.length(),newPassword)})
        }else{
            val folder=File(workspace,"contents").apply{mkdir()};extractSeven(original,folder);val expected=contents(folder)
            checkSpace(expected.values.sumOf{it.coerceAtLeast(0)})
            seven(listOf("a","-t7z","-p","-mhe=${if(req.concealName)"on" else "off"}","-mx=${if(req.compress)5 else 0}","-bsp1","-y","--",result.absolutePath,"."),folder,"Encrypting with the new password","Protecting ${expected.size} items",newPassword)
            complete(expected,list(result,newPassword).entries);test(result,newPassword)
        }
        publish(result)
    }
    private fun plain(e: Throwable): String = when(e){ is org.bouncycastle.crypto.InvalidCipherTextException -> "Incorrect password or damaged encrypted file."; else -> (e.message?.take(300) ?: "The operation failed").trimEnd('.')+"." }
    /** Runs every item. With several, one failure does not stop the others, except when cancelled or out of space. */
    private fun each(names: List<String>, work: (Int) -> Unit) = names.forEachIndexed { index, name ->
        try { work(index);completedUnits++ }
        catch(error: Exception) { if(names.size==1 || Jobs.cancelled || error is InterruptedIOException || error is NoSpaceException) throw error; failures.add(name to plain(error)) }
        finally { workspace.listFiles()?.forEach { if(!LocalFiles.cleanPrivateTree(it))Jobs.cleanupWarning=true } }
    }
    private fun extra() = notes.joinToString("") { " $it" }
    fun run(): JobState {
        try {
            Jobs.check(); require(req.files.isNotEmpty()) { "Select at least one file" }
            when(req.mode) {
                Mode.ENCRYPT -> { val groups = if(req.combine) listOf(req.files) else req.files.map{listOf(it)}; each(groups.map{it[0].name}) { encryptGroup(groups[it],it) } }
                Mode.REKEY -> { require(req.files.size==1);each(listOf(req.files[0].name)) { rekey(req.files[0]) } }
                else -> each(req.files.map{it.name}) { decryptOrVerify(req.files[it],it) }
            }
            if(failures.isNotEmpty()) return JobState(false,"Finished with problems","$completedUnits of ${completedUnits+failures.size} done. Not done: "+failures.take(5).joinToString(" "){(name,why)->if(why.startsWith("\""))why else "\"${name.take(60)}\": $why"}+(if(failures.size>5)" And ${failures.size-5} more." else "")+" Original files are unchanged."+extra(),-1,false,System.currentTimeMillis())
            if(req.mode==Mode.ENCRYPT && !req.retainOriginals) Jobs.guide=OriginalsGuide(req.files,privateCopies.toList(),req.destination!=null,req.verify)
            if(req.mode==Mode.VERIFY || req.mode==Mode.DECRYPT) Jobs.guide?.let{guide->req.files.filter{it.uri.scheme=="file" && it.name in guide.privateCopies}.forEach{guide.tested.add(it.name)}}
            return JobState(false,"${when(req.mode){Mode.ENCRYPT -> "Encryption"; Mode.DECRYPT -> "Decryption"; Mode.VERIFY -> "Verification"; Mode.REKEY -> "Password change"}} complete",
                (if(req.mode == Mode.ENCRYPT) { val note=if(req.verify)"Every selected file is in the archive, and it was checked." else "Archive verification skipped by choice."; "Encrypted copies saved. $note Original files remain unchanged." } else if(req.mode == Mode.VERIFY) "Password and format-specific archive integrity checks passed." else if(req.mode==Mode.REKEY) "Verified copy with the new password saved. Original archive remains unchanged." else "Files written to your chosen folder and read back for copy verification.")+extra(),100,true,System.currentTimeMillis())
        } catch (e: Exception) {
            val total=if(req.mode==Mode.ENCRYPT&&req.combine)1 else req.files.size
            val partial=if(total>1)" $completedUnits of $total were completed." else if(Jobs.cancelled&&privateCopies.isNotEmpty())" The private copy in Storage is complete." else ""
            return JobState(false,if(Jobs.cancelled) "Cancelled" else "Could not complete",(if(Jobs.cancelled) "Original files are unchanged. Check the destination for incomplete copies." else plain(e))+partial+extra(),-1,false,System.currentTimeMillis())
        }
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
        // The same request as the launcher icon, so an open app comes forward instead of a second copy starting.
        val open = packageManager.getLaunchIntentForPackage(packageName) ?: Intent(this,MainActivity::class.java)
        val pending = PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val cancel = PendingIntent.getService(this,1,Intent(this,EncryptionService::class.java).setAction("cancel"),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val showProgress=getSharedPreferences("preferences",MODE_PRIVATE).getBoolean("progressNotifications",true)
        val builder = Notification.Builder(this,if(!state.running)completionChannel else if(showProgress)channel else quietChannel).setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle(if(state.running&&!showProgress)"EncryptIt is working" else state.title).setContentText("EncryptIt • Private operation").setContentIntent(pending).setOnlyAlertOnce(true).setOngoing(state.running).setAutoCancel(!state.running).setVisibility(Notification.VISIBILITY_SECRET)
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
            // If Android ends the app, this is still set at the next launch and the user is told. No names are kept.
            getSharedPreferences("preferences",MODE_PRIVATE).edit().putString("unfinishedJob",when(req.mode){Mode.ENCRYPT->"encryption";Mode.DECRYPT->"decryption";Mode.VERIFY->"archive check";Mode.REKEY->"password change"}+(if(req.destination!=null)" to a folder" else "")).commit()
            val result = try{TaskEngine(this,req) { state -> Jobs.state = state; val now = SystemClock.elapsedRealtime(); if(now-lastNotify>350 && getSharedPreferences("preferences",MODE_PRIVATE).getBoolean("progressNotifications",true)){ runCatching { manager.notify(notificationId,notification(state)) }; lastNotify=now } }.run()}catch(e:Throwable){req.wipePasswords();JobState(false,"Could not complete",e.message?:"The operation ended unexpectedly",completedAt=System.currentTimeMillis())}
            val prefs = getSharedPreferences("preferences",MODE_PRIVATE)
            prefs.edit().remove("unfinishedJob").commit()
            if(prefs.getBoolean("history",false)) { val existing = prefs.getString("events", "") ?: ""; val date = java.text.SimpleDateFormat("dd/MM/yyyy HH:mm",java.util.Locale.UK).format(java.util.Date()); prefs.edit().putString("events", ("$date · ${result.title}\n"+existing).take(3000)).apply() }
            main.post{stopForeground(STOP_FOREGROUND_REMOVE);if(prefs.getBoolean("notifications",true))runCatching{manager.notify(notificationId+1,notification(result))};workerActive=false;stopSelf();Jobs.state=result}
        }.start()
        return START_NOT_STICKY
    }
    override fun onTimeout(startId:Int,fgsType:Int){Jobs.stop();stopSelf(startId)}
    override fun onDestroy(){if(workerActive)Jobs.stop();super.onDestroy()}
}
