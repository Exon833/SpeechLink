# SpeechLink - paths and versions shared by the Android build scripts (sourced, not run).
# SPDX-License-Identifier: GPL-3.0-or-later
project_directory=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
android_sdk=${ANDROID_HOME:-$HOME/Android/sdk}
android_ndk=${ANDROID_NDK_HOME:-$android_sdk/ndk/28.2.13676358}
android_build_tools=${ANDROID_BUILD_TOOLS:-$android_sdk/build-tools/36.0.0}
android_platform_jar=${ANDROID_PLATFORM_JAR:-$android_sdk/platforms/android-37.0-2/android.jar}
android_toolchain="$android_ndk/toolchains/llvm/prebuilt/linux-x86_64"
android_minimum_api=28   # Android 9: AAudio input presets and the camera NDK
for required in "$android_toolchain/bin/clang" "$android_build_tools/aapt2" "$android_platform_jar"; do
    [ -e "$required" ] || { echo "Missing $required (set ANDROID_HOME / ANDROID_NDK_HOME)" >&2; exit 1; }
done
