#!/usr/bin/env bash
# SpeechLink - builds build-android/SpeechLink.apk (arm64-v8a) and the self-test program for the phone.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Usage: Android/build-apk.sh        (run Android/build-dependencies.sh once before)
# Native code: CMake with the NDK. Packaging without Gradle: javac, d8, aapt2 link, jar, zipalign, apksigner.
# Signing: $SPEECHLINK_KEYSTORE (default ~/.android/debug.keystore, created like Android Studio's debug key
# if missing, readable by you only; password from $SPEECHLINK_KEYSTORE_PASSWORD, default "android" like
# every debug key, so use your own key and password for anything you give to others). Keys are never in the repository.
set -euo pipefail

source "$(dirname "$0")/android-settings.sh"
build_directory="$project_directory/build-android"
prefix="$build_directory/dependencies/prefix"
native_directory="$build_directory/native"
apk_directory="$build_directory/apk"
java_home=${JAVA_HOME:-$HOME/Android/jdk-21.0.13.1+2}
keystore=${SPEECHLINK_KEYSTORE:-$HOME/.android/debug.keystore}
export SPEECHLINK_KEYSTORE_PASSWORD=${SPEECHLINK_KEYSTORE_PASSWORD:-android}  # passed by name: never on a command line
version=$(sed -n 's/^project(SpeechLink VERSION \([0-9.]*\).*/\1/p' "$project_directory/CMakeLists.txt")
# Android installs an update only if this number grows: 1.2.0 -> 10200.
version_code=$(echo "$version" | awk -F. '{ print $1 * 10000 + $2 * 100 + $3 }')
[ -f "$prefix/lib/libsodium.a" ] || { echo "Run Android/build-dependencies.sh first" >&2; exit 1; }

# The libraries live outside the NDK's sysroot, so CMake may look for them there too.
PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR="" cmake -S "$project_directory" -B "$native_directory" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$android_ndk/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM="android-$android_minimum_api" -DANDROID_STL=c++_static \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH
cmake --build "$native_directory"

rm -rf "$apk_directory"
mkdir -p "$apk_directory/lib/arm64-v8a" "$apk_directory/classes"
# The APK gets a copy without debug information; crashes are symbolised with build-android/native/libspeechlink.so.
"$android_toolchain/bin/llvm-strip" --strip-debug -o "$apk_directory/lib/arm64-v8a/libspeechlink.so" "$native_directory/libspeechlink.so"
"$java_home/bin/javac" -source 8 -target 8 -bootclasspath "$android_platform_jar" -Xlint:-options -Werror \
    -d "$apk_directory/classes" "$project_directory"/Android/Java/org/speechlink/*.java
"$android_build_tools/d8" --release --min-api "$android_minimum_api" --lib "$android_platform_jar" --output "$apk_directory" \
    $(find "$apk_directory/classes" -name '*.class')
"$android_build_tools/aapt2" link -o "$apk_directory/unaligned.apk" --manifest "$project_directory/Android/AndroidManifest.xml" \
    -I "$android_platform_jar" --min-sdk-version "$android_minimum_api" --target-sdk-version 37 \
    --version-code "$version_code" --version-name "$version"
# Stored uncompressed (-0): Android maps the library straight from the APK (extractNativeLibs="false").
(cd "$apk_directory" && "$java_home/bin/jar" -uM0f unaligned.apk classes.dex lib/arm64-v8a/libspeechlink.so)
"$android_build_tools/zipalign" -P 16 -f 4 "$apk_directory/unaligned.apk" "$apk_directory/aligned.apk"

if [ ! -f "$keystore" ]; then
    mkdir -p "$(dirname "$keystore")"
    (umask 077 && "$java_home/bin/keytool" -genkeypair -keystore "$keystore" -storepass:env SPEECHLINK_KEYSTORE_PASSWORD \
        -alias androiddebugkey -keypass:env SPEECHLINK_KEYSTORE_PASSWORD -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US")
fi
"$android_build_tools/apksigner" sign --ks "$keystore" --ks-pass env:SPEECHLINK_KEYSTORE_PASSWORD \
    --out "$build_directory/SpeechLink.apk" "$apk_directory/aligned.apk"
"$android_build_tools/apksigner" verify "$build_directory/SpeechLink.apk"
echo "Built $build_directory/SpeechLink.apk and $native_directory/speechlink_selftest"
