// SpeechLink - microphone and speaker access through PortAudio. SPDX-License-Identifier: GPL-3.0-or-later
//
// Uses PortAudio's blocking read/write: reading one 20 ms microphone frame also paces the
// call loop, so no separate timer is needed.
#pragma once

#include "Audio/VoiceCodec.hpp"

class AudioDevice {
public:
    // Opens the microphone and speaker chosen in the desktop's sound settings (mono, 48 kHz).
    // Throws std::runtime_error with a readable reason.
    // shortcut: no device picker in the window; add one if users ask for it.
    AudioDevice();
    ~AudioDevice();
    AudioDevice(const AudioDevice&) = delete;
    AudioDevice& operator=(const AudioDevice&) = delete;

    // Both return false when the device has failed for good (unplugged, sound server gone).
    // Short glitches (overflow/underflow) are counted and return true.
    bool readMicrophoneFrame(VoiceFrame& frameOut);   // blocks for about 20 ms
    bool writeSpeakerFrame(const VoiceFrame& frame);  // blocks only if the speaker buffer is full

private:
    void closeStreams();
    void* inputStream = nullptr;
    void* outputStream = nullptr;
    unsigned long microphoneOverflowCount = 0;
    unsigned long speakerUnderflowCount = 0;
};
