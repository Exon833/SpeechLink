// SpeechLink - video frames, quality settings and the VP8 video codec (libvpx).
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Real-time settings in the style of WebRTC: constant bitrate, no look-ahead, error resilience and a
// fast encoder speed, plus a key frame every 3 seconds so a viewer recovers from lost packets on its own.
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

// Picture in the encoder's format: full-size brightness (Y) plane, then quarter-size U and V planes.
struct VideoFrameI420 {
    int width = 0, height = 0;
    std::vector<std::uint8_t> planes;
    void resize(int newWidth, int newHeight);
    std::uint8_t* luma() { return planes.data(); }
    std::uint8_t* chromaBlue() { return planes.data() + static_cast<std::size_t>(width * height); }
    std::uint8_t* chromaRed() { return chromaBlue() + static_cast<std::size_t>((width / 2) * (height / 2)); }
    const std::uint8_t* luma() const { return planes.data(); }
    const std::uint8_t* chromaBlue() const { return planes.data() + static_cast<std::size_t>(width * height); }
    const std::uint8_t* chromaRed() const { return chromaBlue() + static_cast<std::size_t>((width / 2) * (height / 2)); }
};

// Picture ready for the window: one 0x00RRGGBB value per pixel.
struct RgbImage {
    int width = 0, height = 0;
    std::vector<std::uint32_t> pixels;
};

// What the sender chooses in the window.
struct VideoQuality {
    int width = 320, height = 240, framesPerSecond = 15;
    bool operator==(const VideoQuality&) const = default;
};
constexpr std::array<std::array<int, 2>, 4> videoResolutionChoices{{{320, 240}, {640, 360}, {640, 480}, {1280, 720}}};
constexpr std::array<int, 4> videoFrameRateChoices{10, 15, 20, 30};

// Bitrate for a quality: about 0.1 bit per pixel per frame, between 100 kbit/s and 2.5 Mbit/s.
int videoBitrateKilobitsPerSecond(const VideoQuality& quality);

// Camera pictures (YUYV, 4:2:2) to I420 at the output frame's size (scaled by nearest pixel).
void convertYuyvToI420(const std::uint8_t* yuyv, int sourceWidth, int sourceHeight, int sourceBytesPerLine,
                       VideoFrameI420& output);
// One camera picture as Android delivers it (YUV_420_888): a brightness plane and two quarter-size colour
// planes, each with its own row stride; the colour planes may be interleaved (pixel stride 2).
struct CameraPlanes {
    int width = 0, height = 0;  // as the sensor delivers it
    std::span<const std::uint8_t> luma, chromaBlue, chromaRed;
    int lumaRowStride = 0, chromaRowStride = 0, chromaPixelStride = 0;
};
// Turns the picture clockwise by rotationDegrees (0, 90, 180 or 270) so it stands upright, then fills the
// whole output frame (its size is kept) with the middle of it, scaled by nearest pixel. Returns false, and
// leaves the output alone, if the strides would reach past the end of a plane.
bool convertCameraPlanesToI420(const CameraPlanes& source, int rotationDegrees, VideoFrameI420& output);
// I420 to RGB at the same size, for showing the own camera preview.
void convertI420ToRgb(const VideoFrameI420& frame, RgbImage& output);

struct vpx_codec_ctx;

class VideoEncoder {
public:
    explicit VideoEncoder(const VideoQuality& quality);  // throws std::runtime_error if libvpx refuses
    ~VideoEncoder();
    VideoEncoder(const VideoEncoder&) = delete;
    VideoEncoder& operator=(const VideoEncoder&) = delete;
    // Encodes one frame (must have the quality's size). Output may be empty if the encoder skipped the frame.
    bool encode(const VideoFrameI420& frame, bool forceKeyframe, std::vector<std::uint8_t>& encodedOut, bool& isKeyframeOut);
    const VideoQuality& quality() const { return encoderQuality; }

private:
    VideoQuality encoderQuality;
    std::unique_ptr<vpx_codec_ctx> codec;
    std::int64_t frameCounter = 0;
};

class VideoDecoder {
public:
    VideoDecoder();  // throws std::runtime_error if libvpx refuses
    ~VideoDecoder();
    VideoDecoder(const VideoDecoder&) = delete;
    VideoDecoder& operator=(const VideoDecoder&) = delete;
    // Decodes one received frame into an RGB picture. False for damaged data (the caller asks for a key frame).
    bool decode(std::span<const std::uint8_t> encodedFrame, RgbImage& output);

private:
    std::unique_ptr<vpx_codec_ctx> codec;
};
