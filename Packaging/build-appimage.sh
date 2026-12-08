#!/usr/bin/env bash
# SpeechLink - builds SpeechLink-x86_64.AppImage. SPDX-License-Identifier: GPL-3.0-or-later
#
# Usage: Packaging/build-appimage.sh [path to an AppImage type2 runtime file]
# Without a runtime file, appimagetool downloads the runtime from GitHub.
# The AppImage runs on distributions whose glibc is at least as new as the build machine's;
# .github/workflows/appimage.yml builds it on Ubuntu 22.04 (glibc 2.35) for that reason.
set -euo pipefail

project_directory=$(cd "$(dirname "$0")/.." && pwd)
build_directory="$project_directory/build-appimage"
app_directory="$build_directory/AppDir"
output_file="$project_directory/SpeechLink-x86_64.AppImage"

# libstdc++ is linked in statically: a bundled libstdc++.so would replace the host's newer one for
# host libraries loaded into the process (ALSA plugins), which then fail with "GLIBCXX_... not found".
cmake -S "$project_directory" -B "$build_directory" -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc"
cmake --build "$build_directory" -j"$(nproc)"
ctest --test-dir "$build_directory" --output-on-failure || { echo "Self-test failed; not packaging." >&2; exit 1; }

rm -rf "$app_directory"
mkdir -p "$app_directory/usr/bin" "$app_directory/usr/lib" "$app_directory/usr/share/doc/speechlink" \
         "$app_directory/usr/share/applications" "$app_directory/usr/share/icons/hicolor/scalable/apps"
install -m 755 "$build_directory/speechlink" "$app_directory/usr/bin/speechlink"

# Bundle libraries that are not on every distribution. glibc, X11 and the sound server
# libraries (ALSA, JACK, PipeWire) must come from the host system, as in the AppImage exclude list.
for library_name in libsodium.so libopus.so libportaudio.so; do
    library_path=$(ldd "$build_directory/speechlink" | awk -v name="$library_name" 'index($1, name) == 1 { print $3 }')
    [ -n "$library_path" ] || { echo "Library $library_name not found" >&2; exit 1; }
    cp -L "$library_path" "$app_directory/usr/lib/"
done

cat > "$app_directory/AppRun" <<'APPRUN'
#!/bin/sh
here=$(dirname "$(readlink -f "$0")")
export LD_LIBRARY_PATH="$here/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$here/usr/bin/speechlink" "$@"
APPRUN
chmod 755 "$app_directory/AppRun"

cp "$project_directory/Packaging/speechlink.desktop" "$app_directory/"
cp "$project_directory/Packaging/speechlink.desktop" "$app_directory/usr/share/applications/"
cp "$project_directory/Packaging/speechlink.svg" "$app_directory/"
cp "$project_directory/Packaging/speechlink.svg" "$app_directory/usr/share/icons/hicolor/scalable/apps/"
cp "$project_directory/LICENSE" "$project_directory/README.md" "$project_directory/UI/Fonts/OFL.txt" \
   "$app_directory/usr/share/doc/speechlink/"  # OFL: the font licence must ship with the font

runtime_arguments=()
[ $# -ge 1 ] && runtime_arguments=(--runtime-file "$1")
ARCH=x86_64 appimagetool "${runtime_arguments[@]}" "$app_directory" "$output_file"
echo "Built $output_file"
