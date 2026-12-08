// SpeechLink - carrying video frames in fixed-size encrypted packets at a constant rate.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Video packet plaintext (1024 bytes, zero padded):
//   [kind: 20 = fragment, 21 = padding][owner participant id][frame number, 4 bytes]
//   [fragment index][fragment count][flags: bit 0 = key frame][payload length, 2 bytes][payload]
// A sending camera emits the same number of packets every second whatever is on screen (padding
// fills the gaps), so packet sizes and timing reveal nothing about the picture. Only whether a camera
// is being watched, and at which quality, is visible to an observer.
#pragma once

#include "Crypto/SecureChannel.hpp"
#include "Video/VideoCodec.hpp"

#include <chrono>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <vector>

namespace VideoMessageKind {
constexpr unsigned char Fragment = 20;
constexpr unsigned char Padding = 21;
}  // namespace VideoMessageKind

constexpr std::size_t videoFragmentHeaderBytes = 11;
constexpr std::size_t videoFragmentPayloadBytes = videoPlaintextBytes - videoFragmentHeaderBytes;  // 1013
constexpr std::size_t maximumFragmentsPerVideoFrame = 255;

// Packets per second for a quality: the encoder's bitrate plus 25 % headroom for key frames.
int videoPacketsPerSecond(const VideoQuality& quality);

// Splits one encoded frame into fragment plaintexts. Empty if the frame is too large to send.
std::vector<VideoPlaintext> splitVideoFrame(std::span<const std::uint8_t> encodedFrame, std::uint32_t frameNumber, bool keyframe);
VideoPlaintext videoPaddingPlaintext();
std::uint8_t videoOwnerOf(const VideoPlaintext& plaintext);
void setVideoOwner(VideoPlaintext& plaintext, std::uint8_t participantId);

// Sends at a fixed number of packets per second: queued fragments first, padding when there are none.
class VideoPacer {
public:
    explicit VideoPacer(int packetsPerSecond);
    // False (frame not queued) when that would exceed one second of backlog: the caller then forces a
    // key frame, because a viewer cannot decode the frames after a missing one.
    bool queueFrame(std::vector<VideoPlaintext> fragments);
    std::vector<VideoPlaintext> takeDuePackets(std::chrono::steady_clock::time_point now);
    int packetsPerSecond() const { return static_cast<int>(rate); }

private:
    double rate;
    double credit = 0;
    std::chrono::steady_clock::time_point lastTime{};
    std::deque<VideoPlaintext> queue;
};

struct ReassembledVideoFrame {
    std::vector<std::uint8_t> encoded;  // still end-to-end encrypted (see Crypto/VideoEndToEnd.hpp)
    bool keyframe = false;
    std::uint32_t frameNumber = 0;
};

// Puts one sender's fragments back together. After any loss it hands out nothing until the next key
// frame, because frames that build on a missing frame would decode into garbage.
class VideoReassembler {
public:
    std::optional<ReassembledVideoFrame> addFragment(const VideoPlaintext& plaintext);
    bool takeLossNotice();  // true once after a loss: the viewer then asks for a key frame
    void reset();

private:
    bool haveCurrentFrame = false;
    std::uint32_t currentFrame = 0;
    std::vector<std::vector<std::uint8_t>> pieces;
    std::vector<bool> pieceReceived;
    std::size_t receivedCount = 0;
    bool currentIsKeyframe = false;
    bool anyCompleted = false;
    std::uint32_t lastCompletedFrame = 0;
    bool waitingForKeyframe = true;
    bool lossNoticed = false;
};
