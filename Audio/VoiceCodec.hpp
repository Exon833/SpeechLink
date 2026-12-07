// SpeechLink - Opus voice codec. SPDX-License-Identifier: GPL-3.0-or-later
//
// Hard constant bitrate, no silence detection (DTX): every encoded 20 ms frame is exactly
// encodedVoiceFrameBytes long, so encrypted packet sizes reveal nothing about what is said
// (RFC 6562). Silence costs the same bandwidth as speech by design.
#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <span>

constexpr int audioSampleRate = 48000;
constexpr int samplesPerVoiceFrame = 960;  // 20 ms, mono
constexpr int voiceBitrate = 32000;
constexpr std::size_t encodedVoiceFrameBytes = voiceBitrate / 8 / (audioSampleRate / samplesPerVoiceFrame);  // 80

using VoiceFrame = std::array<float, samplesPerVoiceFrame>;

struct OpusEncoder;
struct OpusDecoder;

class VoiceEncoder {
public:
    VoiceEncoder();  // throws std::runtime_error if Opus cannot be set up
    // Writes exactly encodedVoiceFrameBytes. Returns false on encoder failure.
    bool encode(const VoiceFrame& frame, std::span<unsigned char, encodedVoiceFrameBytes> output);

private:
    std::unique_ptr<OpusEncoder, void (*)(OpusEncoder*)> encoder;
};

class VoiceDecoder {
public:
    VoiceDecoder();
    // Empty input = packet lost: Opus fills the gap with a plausible continuation.
    bool decode(std::span<const unsigned char> encodedFrame, VoiceFrame& frameOut);

private:
    std::unique_ptr<OpusDecoder, void (*)(OpusDecoder*)> decoder;
};

// Root-mean-square loudness of a frame, 0 (silence) to about 1 (full scale), for the level meters.
float voiceFrameLevel(const VoiceFrame& frame);
