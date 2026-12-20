// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import java.io.ByteArrayInputStream
import java.security.MessageDigest

fun main(){
    fun detect(bytes:ByteArray)=LocalFiles.identifyArchive(ByteArrayInputStream(bytes))
    check(detect("age-encryption.org/v1\n".toByteArray())==Format.AGE)
    check(detect(byteArrayOf(0x37,0x7a,0xbc.toByte(),0xaf.toByte(),0x27,0x1c))==Format.SEVEN_Z)
    check(runCatching{detect("ordinary text".toByteArray())}.isFailure)
    check(LocalFiles.checkedName("café 東京.txt")=="café 東京.txt")
    check(runCatching{LocalFiles.checkedName("a".repeat(201))}.isFailure)
    check(PasswordQuality.describe("Password123!").startsWith("Predictable"))
    check(PasswordQuality.describe("abcdabcdabcdabcd").startsWith("Predictable"))
    check(PasswordQuality.describe("short").startsWith("Weak"))
    check(PasswordQuality.describe("R!W3oZq7&n4*FsYp#83y").contains("estimate"))
    val first=LocalFiles.digest(ByteArrayInputStream("same length A".toByteArray())){}
    val second=LocalFiles.digest(ByteArrayInputStream("same length B".toByteArray())){}
    check(!MessageDigest.isEqual(first,second))
    println("Release 1.0.3 host checks passed.")
}
