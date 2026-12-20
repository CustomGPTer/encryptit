// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter

/** Password recipient and streaming payload of the public age v1 file format. */
object AgeCodec {
    const val DEFAULT_WORK_FACTOR = 17
    private const val CHUNK = 65536
    private const val VERSION = "age-encryption.org/v1"
    private val rng = SecureRandom()
    private fun random(n: Int) = ByteArray(n).also(rng::nextBytes)
    private fun b64(a: ByteArray) = Base64.getEncoder().withoutPadding().encodeToString(a)
    private fun unb64(s: String, size: Int): ByteArray {
        require(s.matches(Regex("[A-Za-z0-9+/]+"))) { "Invalid age header" }
        return Base64.getDecoder().decode(s).also { require(it.size == size && b64(it) == s) { "Invalid age header" } }
    }
    private fun derive(key: ByteArray, salt: ByteArray?, info: String): ByteArray {
        val k = HKDFBytesGenerator(SHA256Digest())
        k.init(HKDFParameters(key, salt, info.toByteArray(Charsets.US_ASCII)))
        return ByteArray(32).also { k.generateBytes(it, 0, it.size) }
    }
    private fun wrapKey(password: ByteArray, salt: ByteArray, logN: Int): ByteArray {
        require(logN in 1..18) { "This file's password work factor exceeds this device's supported limit" }
        return SCrypt.generate(password, "$VERSION/scrypt".toByteArray(Charsets.US_ASCII) + salt, 1 shl logN, 8, 1, 32)
    }
    private fun crypt(encrypt: Boolean, key: ByteArray, nonce: ByteArray, data: ByteArray): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce))
        val output = ByteArray(c.getOutputSize(data.size))
        var length = c.processBytes(data, 0, data.size, output, 0)
        length += c.doFinal(output, length)
        return if (length == output.size) output else output.copyOf(length)
    }
    private fun mac(fileKey: ByteArray, header: String): ByteArray {
        val key = derive(fileKey, null, "header")
        try { return Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(header.toByteArray(Charsets.US_ASCII)) }
        finally { key.fill(0) }
    }
    private fun nonce(counter: Long, last: Boolean): ByteArray = ByteArray(12).also {
        for (i in 0..7) it[10-i] = (counter ushr (i*8)).toByte()
        it[11] = if (last) 1 else 0
    }
    private fun block(input: InputStream, size: Int): ByteArray {
        val bytes = ByteArray(size)
        var at = 0
        while (at < size) {
            val count = input.read(bytes, at, size-at)
            if (count < 0) break
            if (count == 0) { val one = input.read(); if (one < 0) break; bytes[at++] = one.toByte() } else at += count
        }
        return if (at == size) bytes else bytes.copyOf(at).also { bytes.fill(0) }
    }
    private fun end(input: PushbackInputStream): Boolean {
        val next = input.read()
        if (next == -1) return true
        input.unread(next)
        return false
    }
    private fun line(input: InputStream): String {
        val bytes = java.io.ByteArrayOutputStream()
        while (true) {
            val next = input.read()
            require(next != -1 && bytes.size() <= 200 && (next == 10 || next in 32..126)) { "Invalid age header" }
            if (next == 10) return bytes.toString("US-ASCII")
            bytes.write(next)
        }
    }
    fun encrypt(input: InputStream, output: OutputStream, password: ByteArray, logN: Int = DEFAULT_WORK_FACTOR, onBytes: (Long) -> Unit = {}) {
        val fileKey = random(16)
        val salt = random(16)
        val wrap = wrapKey(password, salt, logN)
        try {
            val wrapped = crypt(true, wrap, ByteArray(12), fileKey)
            val header = "$VERSION\n-> scrypt ${b64(salt)} $logN\n${b64(wrapped)}\n---"
            output.write("$header ${b64(mac(fileKey, header))}\n".toByteArray(Charsets.US_ASCII))
            val payloadSalt = random(16)
            output.write(payloadSalt)
            val key = derive(fileKey, payloadSalt, "payload")
            try {
                val stream = PushbackInputStream(input, 1)
                var counter = 0L
                while (true) {
                    val plain = block(stream, CHUNK)
                    val last = end(stream)
                    try { output.write(crypt(true, key, nonce(counter, last), plain)); onBytes(plain.size.toLong()) }
                    finally { plain.fill(0) }
                    if (last) break
                    check(counter < Long.MAX_VALUE); counter++
                }
                output.flush()
            } finally { key.fill(0) }
        } finally { wrap.fill(0); fileKey.fill(0) }
    }
    fun decrypt(input: InputStream, output: OutputStream, password: ByteArray, onBytes: (Long) -> Unit = {}) {
        require(line(input) == VERSION) { "Not a supported age v1 file" }
        val stanza = line(input)
        val fields = stanza.split(' ')
        require(fields.size == 4 && fields[0] == "->" && fields[1] == "scrypt") { "Only password-encrypted age files are supported" }
        val salt = unb64(fields[2], 16)
        require(fields[3].matches(Regex("[1-9][0-9]*"))) { "Invalid age work factor" }
        val logN = fields[3].toIntOrNull() ?: error("Invalid age work factor")
        val body = line(input)
        val wrapped = unb64(body, 32)
        val lastLine = line(input)
        require(lastLine.startsWith("--- ")) { "Invalid or unsupported age recipient list" }
        val expected = unb64(lastLine.substring(4), 32)
        val wrap = wrapKey(password, salt, logN)
        val fileKey = try { crypt(false, wrap, ByteArray(12), wrapped) } finally { wrap.fill(0) }
        try {
            val header = "$VERSION\n$stanza\n$body\n---"
            require(MessageDigest.isEqual(expected, mac(fileKey, header))) { "Incorrect password or damaged header" }
            val payloadSalt = block(input, 16)
            require(payloadSalt.size == 16) { "Incomplete encrypted file" }
            val key = derive(fileKey, payloadSalt, "payload")
            try {
                val stream = PushbackInputStream(input, 1)
                var counter = 0L
                while (true) {
                    val ciphertext = block(stream, CHUNK+16)
                    require(ciphertext.size >= 16) { "Incomplete encrypted file" }
                    val last = end(stream)
                    require(last || ciphertext.size == CHUNK+16) { "Incomplete encrypted file" }
                    require(counter == 0L || ciphertext.size > 16) { "Invalid final chunk" }
                    val plain = crypt(false, key, nonce(counter, last), ciphertext)
                    try { output.write(plain); onBytes(plain.size.toLong()) } finally { plain.fill(0) }
                    if (last) break
                    check(counter < Long.MAX_VALUE); counter++
                }
                output.flush()
            } finally { key.fill(0) }
        } finally { fileKey.fill(0) }
    }
}
