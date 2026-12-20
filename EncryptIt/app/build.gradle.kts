// SPDX-License-Identifier: GPL-3.0-only
// EncryptIt – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
import java.util.Properties

plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
val signing = Properties().apply { rootProject.file("release-signing.properties").takeIf { it.exists() }?.inputStream()?.use(::load) }
val hasSigning = rootProject.file("encryptit-release.jks").exists() && signing.getProperty("storePassword") != null
android {
    namespace = "uk.jj.encryptit"
    compileSdk = 35
    buildToolsVersion = "37.0.0"
    defaultConfig { applicationId = "uk.jj.encryptit"; minSdk = 29; targetSdk = 35; versionCode = 7; versionName = "1.0.6" }
    signingConfigs { create("release") { storeFile = rootProject.file("encryptit-release.jks"); storePassword = signing.getProperty("storePassword"); keyAlias = signing.getProperty("keyAlias"); keyPassword = signing.getProperty("keyPassword") } }
    buildTypes { release { if (hasSigning) signingConfig = signingConfigs.getByName("release"); isMinifyEnabled = false } }
    packaging { jniLibs { useLegacyPackaging = true; keepDebugSymbols += "**/lib7zz.so" }; resources { excludes += setOf("META-INF/versions/**", "META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/DEPENDENCIES") } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies { implementation(files("libs/bcprov-jdk18on-1.87.jar")) }
