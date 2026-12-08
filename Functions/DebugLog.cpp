// SpeechLink - always-on debug log. SPDX-License-Identifier: GPL-3.0-or-later
#include "Functions/DebugLog.hpp"

#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <string>
#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace {

std::mutex logMutex;

std::FILE* openLogFile() {
    std::filesystem::path stateDirectory;
    if (const char* xdgState = std::getenv("XDG_STATE_HOME"); xdgState != nullptr && xdgState[0] == '/') {
        stateDirectory = xdgState;
    } else if (const char* home = std::getenv("HOME"); home != nullptr && home[0] == '/') {
        stateDirectory = std::filesystem::path(home) / ".local" / "state";
    } else {
        return nullptr;
    }
    std::error_code ignoredError;
    std::filesystem::create_directories(stateDirectory / "speechlink", ignoredError);
    // The log names peers' IP addresses, so it is created readable by the owner only (no umask window).
    const int fileDescriptor = open((stateDirectory / "speechlink" / "speechlink.log").c_str(),
                                    O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fileDescriptor < 0) return nullptr;
    fchmod(fileDescriptor, 0600);  // also tightens a log file left by an older version
    return fdopen(fileDescriptor, "a");
}

const char* levelName(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warning: return "WARNING";
        case LogLevel::Error: return "ERROR";
    }
    return "?";
}

}  // namespace

void writeLogLine(LogLevel level, std::string_view message) {
    const std::string line = std::format("{:%F %T} [{}] {}\n",
        std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now()), levelName(level), message);
    std::lock_guard lock(logMutex);
    static std::FILE* logFile = openLogFile();
    std::fputs(line.c_str(), stderr);
#ifdef __ANDROID__
    static constexpr int logcatPriority[] = {ANDROID_LOG_DEBUG, ANDROID_LOG_INFO, ANDROID_LOG_WARN, ANDROID_LOG_ERROR};
    __android_log_write(logcatPriority[static_cast<int>(level)], "SpeechLink", line.c_str());
#endif
    if (logFile != nullptr) {
        std::fputs(line.c_str(), logFile);
        std::fflush(logFile);
    }
}
