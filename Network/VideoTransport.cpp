// SpeechLink - carrying video frames in fixed-size encrypted packets at a constant rate.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "Network/VideoTransport.hpp"

#include <algorithm>
#include <cmath>

namespace {

void writeBigEndian32(unsigned char* destination, std::uint32_t value) {
    for (int index = 3; index >= 0; --index) {
        destination[index] = static_cast<unsigned char>(value & 0xFF);
        value >>= 8;
    }
}

std::uint32_t readBigEndian32(const unsigned char* source) {
    return (std::uint32_t{source[0]} << 24) | (std::uint32_t{source[1]} << 16) | (std::uint32_t{source[2]} << 8) | source[3];
}

}  // namespace

int videoPacketsPerSecond(const VideoQuality& quality) {
    const double bytesPerSecond = videoBitrateKilobitsPerSecond(quality) * 1000.0 * 1.25 / 8.0;
    return static_cast<int>(std::ceil(bytesPerSecond / static_cast<double>(videoFragmentPayloadBytes)));
}

std::vector<VideoPlaintext> splitVideoFrame(std::span<const std::uint8_t> encodedFrame, std::uint32_t frameNumber, bool keyframe) {
    const std::size_t fragmentCount = std::max<std::size_t>(1, (encodedFrame.size() + videoFragmentPayloadBytes - 1) / videoFragmentPayloadBytes);
    if (fragmentCount > maximumFragmentsPerVideoFrame) return {};
    std::vector<VideoPlaintext> fragments(fragmentCount);
    for (std::size_t index = 0; index < fragmentCount; ++index) {
        VideoPlaintext& plaintext = fragments[index];
        plaintext.fill(0);
        const std::size_t start = index * videoFragmentPayloadBytes;
        const std::size_t length = std::min(videoFragmentPayloadBytes, encodedFrame.size() - std::min(start, encodedFrame.size()));
        plaintext[0] = VideoMessageKind::Fragment;
        writeBigEndian32(plaintext.data() + 2, frameNumber);
        plaintext[6] = static_cast<unsigned char>(index);
        plaintext[7] = static_cast<unsigned char>(fragmentCount);
        plaintext[8] = keyframe ? 1 : 0;
        plaintext[9] = static_cast<unsigned char>(length >> 8);
        plaintext[10] = static_cast<unsigned char>(length & 0xFF);
        std::copy_n(encodedFrame.begin() + static_cast<std::ptrdiff_t>(start), length, plaintext.begin() + videoFragmentHeaderBytes);
    }
    return fragments;
}

VideoPlaintext videoPaddingPlaintext() {
    VideoPlaintext plaintext{};
    plaintext[0] = VideoMessageKind::Padding;
    return plaintext;
}

std::uint8_t videoOwnerOf(const VideoPlaintext& plaintext) { return plaintext[1]; }
void setVideoOwner(VideoPlaintext& plaintext, std::uint8_t participantId) { plaintext[1] = participantId; }

// ---------------- Pacer ----------------

VideoPacer::VideoPacer(int packetsPerSecond) : rate(std::max(1, packetsPerSecond)) {}

bool VideoPacer::queueFrame(std::vector<VideoPlaintext> fragments) {
    if (fragments.empty() || queue.size() + fragments.size() > static_cast<std::size_t>(rate)) return false;
    queue.insert(queue.end(), fragments.begin(), fragments.end());
    return true;
}

std::vector<VideoPlaintext> VideoPacer::takeDuePackets(std::chrono::steady_clock::time_point now) {
    if (lastTime == std::chrono::steady_clock::time_point{}) {
        lastTime = now;
        return {};
    }
    credit += std::chrono::duration<double>(now - lastTime).count() * rate;
    lastTime = now;
    credit = std::min(credit, rate / 5);  // after a stall, catch up at most 200 ms worth (no big bursts)
    std::vector<VideoPlaintext> due;
    while (credit >= 1.0) {
        credit -= 1.0;
        if (queue.empty()) {
            due.push_back(videoPaddingPlaintext());
        } else {
            due.push_back(queue.front());
            queue.pop_front();
        }
    }
    return due;
}

// ---------------- Reassembler ----------------

void VideoReassembler::reset() { *this = VideoReassembler(); }

bool VideoReassembler::takeLossNotice() {
    const bool noticed = lossNoticed;
    lossNoticed = false;
    return noticed;
}

std::optional<ReassembledVideoFrame> VideoReassembler::addFragment(const VideoPlaintext& plaintext) {
    if (plaintext[0] != VideoMessageKind::Fragment) return std::nullopt;  // padding or unknown
    const std::uint32_t frameNumber = readBigEndian32(plaintext.data() + 2);
    const std::size_t index = plaintext[6], count = plaintext[7];
    const bool keyframe = (plaintext[8] & 1) != 0;
    const std::size_t length = (std::size_t{plaintext[9]} << 8) | plaintext[10];
    if (count == 0 || index >= count || length > videoFragmentPayloadBytes) return std::nullopt;  // malformed
    // A jump of more than ~20 s either way (a sender restart, or a bogus number) starts over instead of
    // freezing the picture: everything until the next key frame is held back as after any loss.
    constexpr std::uint32_t resynchronizeDistance = 600;
    if (anyCompleted && (frameNumber > lastCompletedFrame + resynchronizeDistance || frameNumber + resynchronizeDistance < lastCompletedFrame)) {
        reset();
        lossNoticed = true;
    }
    if (anyCompleted && frameNumber <= lastCompletedFrame) return std::nullopt;                  // old or repeated
    if (haveCurrentFrame && frameNumber < currentFrame) return std::nullopt;                       // late piece of a dropped frame

    if (!haveCurrentFrame || frameNumber != currentFrame) {
        // A new frame. An unfinished previous one, or skipped frame numbers, mean something was lost.
        if (haveCurrentFrame || (anyCompleted && frameNumber != lastCompletedFrame + 1)) {
            lossNoticed = true;
            waitingForKeyframe = true;
        }
        haveCurrentFrame = true;
        currentFrame = frameNumber;
        currentIsKeyframe = keyframe;
        pieces.assign(count, {});
        pieceReceived.assign(count, false);
        receivedCount = 0;
    }
    if (count != pieces.size() || pieceReceived[index]) return std::nullopt;  // inconsistent or duplicate
    pieces[index].assign(plaintext.begin() + videoFragmentHeaderBytes,
                         plaintext.begin() + static_cast<std::ptrdiff_t>(videoFragmentHeaderBytes + length));
    pieceReceived[index] = true;
    if (++receivedCount < pieces.size()) return std::nullopt;

    ReassembledVideoFrame frame;
    frame.keyframe = currentIsKeyframe;
    frame.frameNumber = frameNumber;
    for (const auto& piece : pieces) frame.encoded.insert(frame.encoded.end(), piece.begin(), piece.end());
    haveCurrentFrame = false;
    anyCompleted = true;
    lastCompletedFrame = frameNumber;
    pieces.clear();
    pieceReceived.clear();
    if (waitingForKeyframe && !frame.keyframe) {
        lossNoticed = true;  // e.g. just started watching: ask for a key frame instead of waiting up to 3 s
        return std::nullopt;  // cannot be decoded without what came before
    }
    waitingForKeyframe = false;
    return frame;
}
