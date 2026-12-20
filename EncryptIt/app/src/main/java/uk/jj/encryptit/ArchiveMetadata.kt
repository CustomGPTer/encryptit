// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

/** Conservative allow-list for the metadata of a selected 7-Zip archive. */
internal class ArchiveMetadata {
    private var recordsStarted=false
    private var fields=linkedMapOf<String,String>()
    private var total=0L
    private var entries=0
    private var encryptedFiles=0
    private val seen=mutableSetOf<String>()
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
        require(path.isNotBlank() && !path.startsWith('/') && !path.contains('\\') && !path.contains(':') && !path.any{it.code<32} && path.split('/').all{it.isNotEmpty()&&it!="."&&it!=".."}){"Unsupported archive entry path"}
        require(seen.add(path)){"Duplicate archive entry name"}
        val attributes=fields["Attributes"]?:""
        val isDirectory=fields["Folder"]=="+" || attributes.substringBefore(' ').contains('D')
        require(fields.keys.none{it.contains("Symbolic Link",true)||it.contains("Hard Link",true)||it.contains("Alternate Stream",true)} && !attributes.substringAfter(' ',"").startsWith('l')){"Archive links and non-regular entries are unsupported"}
        val size=fields["Size"]?.toLongOrNull()?:error("Missing archive entry size")
        require(size>=0 && ++entries<=20000){"Unsupported archive size or entry count"}
        if(!isDirectory && size>0){
            require(fields["Encrypted"]=="+" && fields["Method"]?.contains("7zAES")==true){"Every non-empty file must be password-encrypted"}
            encryptedFiles++
        }
        total=Math.addExact(total,size)
        fields.clear()
    }
    fun finish():Long {flush();require(recordsStarted&&entries>0&&encryptedFiles>0){"No password-encrypted file data found"};return total}
}
