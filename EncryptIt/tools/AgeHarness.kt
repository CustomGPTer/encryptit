// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import java.io.File

/** Standalone format test harness for synthetic fixtures only. */
fun main(args: Array<String>) {
    require(args.size in 3..4)
    val password = System.getenv("ENCRYPTIT_TEST_PASSWORD")?.toByteArray(Charsets.UTF_8) ?: error("Set the synthetic test password")
    try {
        File(args[1]).inputStream().use { input -> File(args[2]).outputStream().use { output ->
            when (args[0]) {
                "encrypt" -> AgeCodec.encrypt(input,output,password,args.getOrNull(3)?.toInt() ?: AgeCodec.DEFAULT_WORK_FACTOR)
                "decrypt" -> AgeCodec.decrypt(input,output,password)
                else -> error("Expected encrypt or decrypt")
            }
        } }
    } finally { password.fill(0) }
}
