// SpeechLink - listing the computer's microphones and recording from a chosen one.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Uses the PulseAudio client library, which also talks to PipeWire (pipewire-pulse), because it can
// list inputs by their human-readable names and record from a named one; PortAudio cannot.
// "Monitor" sources (recordings of what the speakers play) are never listed: offering them would
// let others hear everything this computer plays.
#pragma once

#include "Audio/VoiceCodec.hpp"

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct MicrophoneSource {
    std::string internalName;  // the sound server's name, never sent to others
    std::string description;   // human-readable, e.g. "Webcam C110 Mono"
};

// Real microphones, sorted by internal name so the order stays the same between calls.
// Empty when no PulseAudio/PipeWire server answers within 2 seconds.
std::vector<MicrophoneSource> listMicrophoneSources(std::size_t maximumCount);

// Records one microphone on its own thread and keeps the newest few 20 ms frames.
// Stopping never waits: a stuck or unplugged device must not freeze the call. The recording thread
// shares its state through a shared pointer and finishes by itself once the device returns.
class NamedMicrophoneCapture {
public:
    explicit NamedMicrophoneCapture(std::string internalName);
    ~NamedMicrophoneCapture();  // returns at once
    NamedMicrophoneCapture(const NamedMicrophoneCapture&) = delete;
    NamedMicrophoneCapture& operator=(const NamedMicrophoneCapture&) = delete;
    // Takes the oldest waiting frame. False when none is ready (starting up, or the device failed).
    bool takeFrame(VoiceFrame& frameOut);

private:
    struct SharedState {
        std::atomic<bool> stopRequested = false;
        std::mutex framesMutex;
        std::deque<VoiceFrame> frames;  // guarded by framesMutex
    };
    static void recordUntilStopped(std::string internalName, std::shared_ptr<SharedState> state);
    std::shared_ptr<SharedState> state;
};
