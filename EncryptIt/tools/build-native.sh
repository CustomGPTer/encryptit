#!/usr/bin/env bash
set -euo pipefail
# Rebuild the bundled 7-Zip console executables for supported Android ABIs.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed Android NDK r30}"
chain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
unzip -q "$ROOT/third_party/7zip-26.06-source.zip" -d "$work"
cd "$work/7zip-26.06/CPP/7zip/Bundles/Alone2"
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  case "$abi" in
    arm64-v8a) triple=aarch64-linux-android ;;
    armeabi-v7a) triple=armv7a-linux-androideabi ;;
    x86_64) triple=x86_64-linux-android ;;
    x86) triple=i686-linux-android ;;
  esac
  make -f makefile.gcc -j "${BUILD_JOBS:-4}" O="obj-$abi" CC="$chain/${triple}29-clang" CXX="$chain/${triple}29-clang++" LIB2=-ldl LDFLAGS_STATIC_3=-static-libstdc++ CFLAGS_WARN_WALL='-Wall -Wextra'
  mkdir -p "$ROOT/app/src/main/jniLibs/$abi"
  cp "obj-$abi/7zz" "$ROOT/app/src/main/jniLibs/$abi/lib7zz.so"
done
