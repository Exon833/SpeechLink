# SpeechLink - end-to-end encrypted peer-to-peer voice calls.
# Copyright (C) 2026 SpeechLink contributors. Licensed under GPL-3.0-or-later (see LICENSE).

cmake_minimum_required(VERSION 3.20)
project(SpeechLink VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SPEECHLINK_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SPEECHLINK_FUZZ "Build the libFuzzer packet parser harness (needs clang)" OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.22)
pkg_check_modules(OPUS REQUIRED IMPORTED_TARGET opus)
pkg_check_modules(PORTAUDIO REQUIRED IMPORTED_TARGET portaudio-2.0)
pkg_check_modules(PULSE REQUIRED IMPORTED_TARGET libpulse libpulse-simple)  # listing and recording named microphones
pkg_check_modules(VPX REQUIRED IMPORTED_TARGET vpx)  # VP8 video codec (cameras are read directly through Video4Linux2)
pkg_check_modules(XLIB REQUIRED IMPORTED_TARGET x11)
find_package(Threads REQUIRED)

# Debugging always stays on: debug symbols, assertions kept (no NDEBUG), all warnings are errors.
set(SPEECHLINK_COMPILE_FLAGS -O2 -g -UNDEBUG -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
    -fstack-protector-strong -fstack-clash-protection -D_GLIBCXX_ASSERTIONS)
set(SPEECHLINK_LINK_FLAGS -pie -Wl,-z,relro,-z,now,-z,noexecstack)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    list(APPEND SPEECHLINK_COMPILE_FLAGS -fcf-protection)
endif()
if(SPEECHLINK_FUZZ)
    list(APPEND SPEECHLINK_COMPILE_FLAGS -fsanitize=fuzzer-no-link)  # coverage feedback from the library too
endif()
if(SPEECHLINK_SANITIZE OR SPEECHLINK_FUZZ)
    list(APPEND SPEECHLINK_COMPILE_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
    list(APPEND SPEECHLINK_LINK_FLAGS -fsanitize=address,undefined)
else()
    list(APPEND SPEECHLINK_COMPILE_FLAGS -D_FORTIFY_SOURCE=3) # conflicts with ASan, so only without it
endif()

# The bundled font (JetBrains Mono, SIL Open Font License 1.1, UI/Fonts/OFL.txt) is compiled into the
# program, so the window needs no font files or font libraries at run time.
set(EMBEDDED_FONT_FILE ${CMAKE_CURRENT_SOURCE_DIR}/UI/Fonts/JetBrainsMono-Regular.ttf)
set(EMBEDDED_FONT_SOURCE ${CMAKE_CURRENT_BINARY_DIR}/EmbeddedFont.cpp)
add_custom_command(OUTPUT ${EMBEDDED_FONT_SOURCE}
    COMMAND ${CMAKE_COMMAND} -DINPUT=${EMBEDDED_FONT_FILE} -DOUTPUT=${EMBEDDED_FONT_SOURCE} -DARRAY_NAME=embeddedFont
            -P ${CMAKE_CURRENT_SOURCE_DIR}/UI/Fonts/EmbedFile.cmake
    DEPENDS ${EMBEDDED_FONT_FILE} ${CMAKE_CURRENT_SOURCE_DIR}/UI/Fonts/EmbedFile.cmake
    COMMENT "Embedding the JetBrains Mono font")

# Everything except the window and main(), so the self-test and fuzzer can link it.
add_library(speechlink_core STATIC
    Functions/DebugLog.cpp
    Functions/SecureMemory.cpp
    Functions/CallWorker.cpp
    Functions/CallWorkerVideo.cpp
    Crypto/PasswordHandshake.cpp
    Crypto/SecureChannel.cpp
    Crypto/VideoEndToEnd.cpp
    Network/UdpSocket.cpp
    Network/CallMessages.cpp
    Network/CallSession.cpp
    Network/CallSessionSharing.cpp
    Network/CallSessionVideo.cpp
    Network/VideoTransport.cpp
    Video/CameraCapture.cpp
    Video/VideoCodec.cpp
    Audio/AudioDevice.cpp
    Audio/MicrophoneSources.cpp
    Audio/VoiceCodec.cpp
    UI/FontRenderer.cpp
    ${EMBEDDED_FONT_SOURCE})
target_include_directories(speechlink_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(speechlink_core PUBLIC ${SPEECHLINK_COMPILE_FLAGS})
target_link_options(speechlink_core PUBLIC ${SPEECHLINK_LINK_FLAGS})
target_link_libraries(speechlink_core PUBLIC
    PkgConfig::SODIUM PkgConfig::OPUS PkgConfig::PORTAUDIO PkgConfig::PULSE PkgConfig::VPX Threads::Threads)

add_executable(speechlink Main/Main.cpp UI/Window.cpp UI/Widgets.cpp)
target_link_libraries(speechlink PRIVATE speechlink_core PkgConfig::XLIB)
install(TARGETS speechlink RUNTIME DESTINATION bin)
install(FILES LICENSE UI/Fonts/OFL.txt DESTINATION share/doc/speechlink)

enable_testing()
add_executable(speechlink_selftest Tests/SelfTest.cpp)
target_link_libraries(speechlink_selftest PRIVATE speechlink_core)
add_test(NAME selftest COMMAND speechlink_selftest)
set_tests_properties(selftest PROPERTIES ENVIRONMENT
    "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/Tests/LeakSanitizerSuppressions.txt")

if(SPEECHLINK_FUZZ)
    add_executable(speechlink_fuzz Tests/FuzzPacketParser.cpp)
    target_compile_options(speechlink_fuzz PRIVATE -fsanitize=fuzzer)
    target_link_options(speechlink_fuzz PRIVATE -fsanitize=fuzzer)
    target_link_libraries(speechlink_fuzz PRIVATE speechlink_core)
endif()
