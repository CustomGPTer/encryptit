// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.encryptit

import java.util.Locale

/** An offline advisory estimate; never transmits or stores the entered password. */
object PasswordQuality {
    private val common = setOf("password", "password123", "passw0rd", "letmein", "welcome", "admin", "qwerty", "iloveyou", "changeme", "football", "monkey", "dragon", "trustno1", "123456", "12345678", "123456789", "111111", "abc123", "qwerty123", "correcthorsebatterystaple")
    private val predictable = listOf("password", "passw0rd", "qwerty", "letmein", "123456", "abcdef", "welcome", "changeme", "iloveyou")
    fun describe(password:String):String {
        if(password.isEmpty())return "Minimum 12 characters. Use a unique random password or a randomly generated passphrase."
        val lowered=password.lowercase(Locale.ROOT)
        val compact=lowered.filter{it.isLetterOrDigit()}
        val commonPattern=compact in common || predictable.any { compact.startsWith(it) && compact.length-it.length<=8 }
        val repeated=(1..minOf(5,lowered.length/2)).any { length -> lowered.indices.all{lowered[it]==lowered[it%length]} }
        val sequential=compact.length>=6&&compact.all{it.isDigit()}&&compact.zipWithNext().all{(a,b)->(b-a)==1|| (a=='9'&&b=='0')}
        val unique=password.toSet().size
        val groups=listOf(password.any{it.isLowerCase()},password.any{it.isUpperCase()},password.any{it.isDigit()},password.any{!it.isLetterOrDigit()}).count{it}
        val rating=when {
            commonPattern||repeated||sequential -> "Predictable — choose a different password"
            password.length<12||unique<5 -> "Weak — choose a longer password"
            password.length>=20&&unique>=10 -> "Strong estimate"
            password.length>=14&&groups>=3&&unique>=8 -> "Good estimate"
            else -> "Consider a longer random password"
        }
        return "$rating · ${password.length} characters. This is a local estimate, not a guarantee or a breach-database check. Avoid reused passwords."
    }
}
