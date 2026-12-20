// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

/** Validates synthetic listing output from the maintained 7-Zip engine. */
fun main() {
    val parser=ArchiveMetadata()
    System.`in`.bufferedReader().forEachLine{parser.accept(it)}
    println("Verified listing size: ${parser.finish()}")
}
