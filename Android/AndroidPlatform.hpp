// SpeechLink - Android glue: the app's entry point, calls into the Java activity (Android/Java), and the
// input the activity forwards. SPDX-License-Identifier: GPL-3.0-or-later
//
// The Java calls work from any thread and return harmless defaults (false, empty) when there is no
// activity, e.g. in the self-test run as a plain program through adb.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

struct android_app;

namespace AndroidPlatform {

// Connects to the Java activity, runs `program` and returns once Android has closed the activity.
void runWithActivity(android_app* app, int (*program)());
android_app* application();  // nullptr outside the app
// Processes the app's lifecycle events; waits at most timeoutMilliseconds for one. True once Android
// wants the app to close.
bool processLifecycleEvents(int timeoutMilliseconds);
void insets(int& topPixels, int& bottomPixels);  // status bar at the top; navigation bar or keyboard at the bottom

bool hasPermission(const char* permissionName);  // e.g. "android.permission.CAMERA"
void requestCameraPermission();
void setTextInputMode(int mode);  // TextInputKind as a number
void setCallInProgress(bool inCall);
int displayRotationDegrees();     // 0, 90, 180 or 270
struct MicrophoneEntry {
    int deviceId;
    std::string description;
};
std::vector<MicrophoneEntry> listMicrophones();

// Input forwarded by the activity, in arrival order. Text may be password characters: events live in
// fixed arrays that are wiped after use.
struct InputEvent {
    enum class Kind : std::uint8_t { Touch, Text, Backspace, Enter, Tab } kind = Kind::Touch;
    int touchAction = 0;  // Android MotionEvent action: 0 down, 1 up, 2 move, 3 cancel
    float x = 0, y = 0;   // screen pixels
    int count = 0;        // backspaces
    std::uint8_t textLength = 0;
    std::array<char, 48> text{};  // UTF-8, whole characters, printable only
};
// Moves waiting events into `destination`; returns how many.
std::size_t takeInputEvents(std::span<InputEvent> destination);
// Splits UTF-8 text into Text events without cutting a character, dropping control characters.
// Returns how many events were written (stops when `destination` is full).
std::size_t textToInputEvents(std::span<const char> utf8, std::span<InputEvent> destination);

}  // namespace AndroidPlatform
