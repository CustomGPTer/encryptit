#!/usr/bin/env bash
# Reproducible alternative for environments without the Android Gradle plugin cache.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
: "${ANDROID_HOME:?Set ANDROID_HOME to the installed Android SDK}"
: "${GRADLE_HOME:?Set GRADLE_HOME to Gradle 8.13 (which contains Kotlin 2.0.21)}"
: "${JAVA_HOME:?Set JAVA_HOME to a JDK 17 or newer}"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"
sdk="$ANDROID_HOME/build-tools/37.0.0"
android="$ANDROID_HOME/platforms/android-35/android.jar"
stdlib="$GRADLE_HOME/lib/kotlin-stdlib-2.0.21.jar"
bc="$root/app/libs/bcprov-jdk18on-1.87.jar"
source="$root/app/src/main"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
gradle_file="$root/app/build.gradle.kts"
version_code="$(sed -nE 's/.*versionCode = ([0-9]+).*/\1/p' "$gradle_file")"
version_name="$(sed -nE 's/.*versionName = "([^"]+)".*/\1/p' "$gradle_file")"
: "${version_code:?No versionCode in app/build.gradle.kts}" "${version_name:?No versionName in app/build.gradle.kts}"
mkdir -p "$work/generated" "$work/classes" "$work/dex" "$work/pack/lib" "$root/app/build/outputs/apk/release"
# The normal Gradle plugin supplies the manifest package and native packaging flags.
sed 's/<manifest /<manifest package="uk.jj.encryptit" /; s/<application /<application android:extractNativeLibs="true" /' "$source/AndroidManifest.xml" > "$work/AndroidManifest.xml"
"$sdk/aapt2" compile --dir "$source/res" -o "$work/resources.zip"
"$sdk/aapt2" link -o "$work/resources.apk" --manifest "$work/AndroidManifest.xml" -I "$android" --java "$work/generated" --min-sdk-version 29 --target-sdk-version 35 --version-code "$version_code" --version-name "$version_name" -A "$source/assets" --auto-add-overlay -R "$work/resources.zip"
mapfile -t generated < <(find "$work/generated" -name '*.java' -type f)
"$JAVA_HOME/bin/javac" -source 8 -target 8 -classpath "$android" -d "$work/classes" "${generated[@]}"
mapfile -t sources < <(find "$source/java" -name '*.kt' -type f)
"$JAVA_HOME/bin/java" -Xmx1g -cp "$GRADLE_HOME/lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 -classpath "$android:$stdlib:$bc:$work/classes" -d "$work/classes" "${sources[@]}"
if [[ "${1:-}" == "--host-checks" ]]; then
    mkdir -p "$work/host-checks"
    "$JAVA_HOME/bin/java" -Xmx512m -cp "$GRADLE_HOME/lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 -classpath "$android:$stdlib:$bc:$work/classes" -d "$work/host-checks" "$root/tools/Release103Harness.kt" "$root/tools/AgeHarness.kt"
    "$JAVA_HOME/bin/java" -cp "$android:$stdlib:$bc:$work/classes:$work/host-checks" uk.jj.encryptit.Release103HarnessKt
    JAVA_BINARY="$JAVA_HOME/bin/java" python3 "$root/tools/check_age.py" "$stdlib:$bc:$work/classes:$work/host-checks"
fi
(cd "$work/classes" && zip -q -r "$work/classes.jar" .)
cp "$bc" "$work/bc.jar"
zip -q -d "$work/bc.jar" 'META-INF/versions/*' 'META-INF/*.SF' 'META-INF/*.RSA' 'META-INF/*.DSA' 'module-info.class' || test "$?" = 12
"$sdk/d8" --release --min-api 29 --lib "$android" --output "$work/dex" "$work/classes.jar" "$stdlib" "$work/bc.jar"
cp "$work/dex/"*.dex "$work/pack/"
cp -R "$source/jniLibs/." "$work/pack/lib/"
unzip -q "$stdlib" 'kotlin/*.kotlin_builtins' 'META-INF/*.kotlin_module' -d "$work/pack"
unzip -q "$bc" 'META-INF/LICENSE.md' 'META-INF/services/java.security.Provider' 'org/bouncycastle/x509/*Messages*.properties' -d "$work/pack"
cp "$work/resources.apk" "$work/unsigned.apk"
(cd "$work/pack" && zip -q -r "$work/unsigned.apk" .)
"$sdk/zipalign" -f -P 16 4 "$work/unsigned.apk" "$work/aligned.apk"
prop="$root/release-signing.properties"
export ENCRYPTIT_STORE_PASS="$(sed -n 's/^storePassword=//p' "$prop")"
export ENCRYPTIT_KEY_PASS="$(sed -n 's/^keyPassword=//p' "$prop")"
alias_name="$(sed -n 's/^keyAlias=//p' "$prop")"
result="$root/app/build/outputs/apk/release/app-release.apk"
"$sdk/apksigner" sign --min-sdk-version 29 --ks "$root/encryptit-release.jks" --ks-key-alias "$alias_name" --ks-pass env:ENCRYPTIT_STORE_PASS --key-pass env:ENCRYPTIT_KEY_PASS --out "$result" "$work/aligned.apk"
unset ENCRYPTIT_STORE_PASS ENCRYPTIT_KEY_PASS
"$sdk/apksigner" verify "$result"
"$sdk/zipalign" -c -P 16 4 "$result"
echo 'Signed release built successfully.'
