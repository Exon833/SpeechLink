// SpeechLink - always-on debug log. SPDX-License-Identifier: GPL-3.0-or-later
//
// Every message goes to stderr and to $XDG_STATE_HOME/speechlink/speechlink.log
// (default ~/.local/state/speechlink/speechlink.log), so problems are captured even
// when the program is started from a desktop launcher or AppImage without a terminal.
// On Android every message also goes to logcat (tag SpeechLink), and the file is in the app's private
// storage (files/speechlink/speechlink.log; android_main points XDG_STATE_HOME there).
//
// Secrets are kept in SecureBuffer, which has no std::formatter, so trying to log a key
// or a password is a compile error instead of a leak.
#pragma once

#include <format>
#include <string_view>

enum class LogLevel { Debug, Info, Warning, Error };

void writeLogLine(LogLevel level, std::string_view message);

template <typename... Arguments>
void logDebug(std::format_string<Arguments...> format, Arguments&&... arguments) {
    writeLogLine(LogLevel::Debug, std::format(format, std::forward<Arguments>(arguments)...));
}
template <typename... Arguments>
void logInfo(std::format_string<Arguments...> format, Arguments&&... arguments) {
    writeLogLine(LogLevel::Info, std::format(format, std::forward<Arguments>(arguments)...));
}
template <typename... Arguments>
void logWarning(std::format_string<Arguments...> format, Arguments&&... arguments) {
    writeLogLine(LogLevel::Warning, std::format(format, std::forward<Arguments>(arguments)...));
}
template <typename... Arguments>
void logError(std::format_string<Arguments...> format, Arguments&&... arguments) {
    writeLogLine(LogLevel::Error, std::format(format, std::forward<Arguments>(arguments)...));
}
