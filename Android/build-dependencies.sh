#!/usr/bin/env bash
# SpeechLink - cross-compiles libsodium, Opus and libvpx for Android (arm64-v8a) as static libraries.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Usage: Android/build-dependencies.sh <directory with the three source tarballs>
# The tarballs are checked against the SHA-256 sums pinned below before anything is unpacked:
#   https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz   (+ .minisig, see README)
#   https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz                   (Xiph's SHA256SUMS.txt)
#   https://github.com/webmproject/libvpx/archive/refs/tags/v1.17.0.tar.gz       (saved as libvpx-1.17.0.tar.gz;
#       contains commit 6df3ec34557879fff673706f4a1d9fbd0f3a6f0e, the official v1.17.0 tag)
set -euo pipefail

source "$(dirname "$0")/android-settings.sh"
tarball_directory=$(cd "${1:?Give the directory holding the source tarballs}" && pwd)
dependencies_directory="$project_directory/build-android/dependencies"
prefix="$dependencies_directory/prefix"

check_tarball() {  # name, sha256
    echo "$2  $tarball_directory/$1" | sha256sum --check --quiet || { echo "$1: checksum mismatch, refusing to build" >&2; exit 1; }
}
check_tarball libsodium-1.0.22.tar.gz adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
check_tarball opus-1.6.1.tar.gz 6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1
check_tarball libvpx-1.17.0.tar.gz 1020f184046187baa2985dbde38e0691f49c44088bca7a1842b0236c6081dc0a

rm -rf "$dependencies_directory"
mkdir -p "$dependencies_directory" "$prefix"
for tarball in libsodium-1.0.22 opus-1.6.1 libvpx-1.17.0; do
    tar -xzf "$tarball_directory/$tarball.tar.gz" -C "$dependencies_directory"
done

export CC="$android_toolchain/bin/aarch64-linux-android$android_minimum_api-clang"
export CXX="$android_toolchain/bin/aarch64-linux-android$android_minimum_api-clang++"
export AR="$android_toolchain/bin/llvm-ar" RANLIB="$android_toolchain/bin/llvm-ranlib"
export STRIP="$android_toolchain/bin/llvm-strip" NM="$android_toolchain/bin/llvm-nm" AS="$CC"
# Same hardening as the Linux build where the NDK supports it (arm64 has no -fcf-protection;
# branch protection, PAC/BTI, is its equivalent).
export CFLAGS="-O2 -g -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -mbranch-protection=standard"
export LDFLAGS="-Wl,-z,relro,-z,now,-z,noexecstack"

(cd "$dependencies_directory/libsodium-1.0.22" &&
    ./configure --host=aarch64-linux-android --prefix="$prefix" --disable-shared --enable-static --with-pic --disable-dependency-tracking &&
    make -j"$(nproc)" && make install)

cmake -S "$dependencies_directory/opus-1.6.1" -B "$dependencies_directory/opus-build" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$android_ndk/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM="android-$android_minimum_api" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DBUILD_SHARED_LIBS=OFF -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_BUILD_TESTING=OFF -DOPUS_FORTIFY_SOURCE=ON -DOPUS_STACK_PROTECTOR=ON
cmake --build "$dependencies_directory/opus-build" && cmake --install "$dependencies_directory/opus-build"

# Only VP8 is used by SpeechLink, so VP9 is left out (smaller, less attack surface).
(cd "$dependencies_directory/libvpx-1.17.0" &&
    ./configure --target=arm64-android-gcc --prefix="$prefix" --disable-vp9 --disable-examples --disable-tools \
        --disable-docs --disable-unit-tests --enable-pic --enable-static --disable-shared --enable-realtime-only \
        --extra-cflags="$CFLAGS" &&
    make -j"$(nproc)" && make install)

echo "Dependencies installed in $prefix"
