// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

/** Conservative allow-list for the metadata of a selected 7-Zip archive. */
internal class ArchiveMetadata {
    private var recordsStarted=false
    private var fields=linkedMapOf<String,String>()
    private var encryptedFiles=0
    /** Every file (with its size) and folder (size -1) that can be restored. */
    val entries=linkedMapOf<String,Long>()
    /** Shortcuts to other files. They are never restored. */
    val links=linkedSetOf<String>()
    var total=0L
        private set
    fun accept(line:String){
        if(line.trimEnd() == "----------"){recordsStarted=true;return}
        if(!recordsStarted)return
        if(line.isBlank()){flush();return}
        val pair=line.split(" = ",limit=2)
        require(pair.size==2 && pair[0].isNotBlank()){ "Unsupported archive metadata" }
        require(fields.put(pair[0],pair[1])==null){ "Ambiguous archive metadata" }
    }
    private fun flush(){
        if(fields.isEmpty())return
        val path=fields["Path"]?:error("Missing archive entry name")
        require(path.isNotBlank() && !path.startsWith('/') && !path.contains('\\') && !path.any{it.code<32} && path.split('/').all{it.isNotEmpty()&&it!="."&&it!=".."}){"This archive holds an item with an unsafe name, so it was not opened."}
        require(path !in entries && path !in links){"This archive holds two items with the same name: ${path.take(80)}"}
        require(entries.size+links.size<LocalFiles.MAX_ENTRIES){"This archive holds more than ${LocalFiles.MAX_ENTRIES_TEXT} items, which is the most EncryptIt can open."}
        val attributes=fields["Attributes"]?:""
        val windows=attributes.substringBefore(' ')
        val isLink=attributes.substringAfter(' ',"").startsWith('l') || windows.contains('L') ||
            fields.any{(key,value)->value.isNotBlank()&&(key.contains("Symbolic Link",true)||key.contains("Hard Link",true))}
        require(fields.keys.none{it.contains("Alternate Stream",true)}){"This archive holds items that EncryptIt cannot restore."}
        if(isLink){links.add(path);fields.clear();return}
        val isDirectory=fields["Folder"]=="+" || windows.contains('D')
        val size=fields["Size"]?.toLongOrNull()?:error("Missing archive entry size")
        require(size>=0){"Unsupported archive entry size"}
        if(!isDirectory && size>0){
            require(fields["Encrypted"]=="+" && fields["Method"]?.contains("7zAES")==true){"This archive holds files that are not password-encrypted."}
            encryptedFiles++
        }
        entries[path]=if(isDirectory)-1L else size
        total=Math.addExact(total,size)
        fields.clear()
    }
    fun finish():Long {
        flush();require(recordsStarted&&entries.isNotEmpty()&&encryptedFiles>0){"No password-encrypted file data found"}
        // Nothing may be stored underneath a link, or it could be written outside the folder.
        if(links.isNotEmpty())require(entries.keys.none{path->var at=path.lastIndexOf('/');var bad=false;while(at>0&&!bad){bad=path.substring(0,at) in links;at=path.lastIndexOf('/',at-1)};bad}){"This archive holds an item with an unsafe path, so it was not opened."}
        return total
    }
}
