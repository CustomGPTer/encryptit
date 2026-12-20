// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

class VaultProvider: ContentProvider() {
    override fun onCreate() = true
    private fun file(uri:Uri):File {
        val root=LocalFiles.vault(context ?: throw FileNotFoundException()).canonicalFile
        val name=uri.pathSegments.singleOrNull() ?: throw FileNotFoundException()
        val target=File(root,name).canonicalFile
        if(target.parentFile!=root || !target.isFile || (!target.name.endsWith(".age")&&!target.name.endsWith(".7z"))) throw FileNotFoundException()
        return target
    }
    override fun getType(uri:Uri)=if(file(uri).name.endsWith(".7z"))"application/x-7z-compressed" else "application/age"
    override fun openFile(uri:Uri,mode:String):ParcelFileDescriptor { if(mode!="r")throw FileNotFoundException();return ParcelFileDescriptor.open(file(uri),ParcelFileDescriptor.MODE_READ_ONLY) }
    override fun query(uri:Uri,projection:Array<out String>?,selection:String?,selectionArgs:Array<out String>?,sortOrder:String?):Cursor { val f=file(uri);val cols=projection?.toList()?:listOf(OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE);return MatrixCursor(cols.toTypedArray()).apply{addRow(cols.map{when(it){OpenableColumns.DISPLAY_NAME->f.name;OpenableColumns.SIZE->f.length();else->null}})} }
    override fun insert(uri:Uri,values:ContentValues?):Uri?=throw UnsupportedOperationException()
    override fun update(uri:Uri,values:ContentValues?,selection:String?,selectionArgs:Array<out String>?):Int=throw UnsupportedOperationException()
    override fun delete(uri:Uri,selection:String?,selectionArgs:Array<out String>?):Int=throw UnsupportedOperationException()
}
