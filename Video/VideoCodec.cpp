// SpeechLink - video frames, quality settings and the VP8 video codec. SPDX-License-Identifier: GPL-3.0-or-later
#include "Video/VideoCodec.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <stdexcept>
#include <vpx/vp8cx.h>
#include <vpx/vp8dx.h>
#include <vpx/vpx_decoder.h>
#include <vpx/vpx_encoder.h>

namespace {

constexpr unsigned maximumDecodedDimension = 1920;  // the largest choice is 1280x720; anything bigger is refused

std::uint8_t clampToByte(int value) { return static_cast<std::uint8_t>(std::clamp(value, 0, 255)); }

// BT.601 limited range, the usual format of webcams and VP8.
std::uint32_t rgbFromYuv(int luma, int blue, int red) {
    const int c = luma - 16, d = blue - 128, e = red - 128;
    const int r = (298 * c + 409 * e + 128) >> 8;
    const int g = (298 * c - 100 * d - 208 * e + 128) >> 8;
    const int b = (298 * c + 516 * d + 128) >> 8;
    return (std::uint32_t{clampToByte(r)} << 16) | (std::uint32_t{clampToByte(g)} << 8) | clampToByte(b);
}

}  // namespace

void VideoFrameI420::resize(int newWidth, int newHeight) {
    width = newWidth;
    height = newHeight;
    planes.assign(static_cast<std::size_t>(width * height + 2 * (width / 2) * (height / 2)), 0);
}

int videoBitrateKilobitsPerSecond(const VideoQuality& quality) {
    const long kilobits = static_cast<long>(quality.width) * quality.height * quality.framesPerSecond / 10000;
    return static_cast<int>(std::clamp(kilobits, 100L, 2500L));
}

void convertYuyvToI420(const std::uint8_t* yuyv, int sourceWidth, int sourceHeight, int sourceBytesPerLine,
                       VideoFrameI420& output) {
    // YUYV stores two pixels in four bytes: Y0 U Y1 V. Each output pixel takes the nearest source pixel.
    for (int y = 0; y < output.height; ++y) {
        const int sourceY = y * sourceHeight / output.height;
        const std::uint8_t* sourceRow = yuyv + static_cast<std::ptrdiff_t>(sourceY) * sourceBytesPerLine;
        for (int x = 0; x < output.width; ++x) {
            const int sourceX = x * sourceWidth / output.width;
            output.luma()[y * output.width + x] = sourceRow[sourceX * 2];
            if ((x % 2) == 0 && (y % 2) == 0) {
                const int pairStart = (sourceX / 2) * 4;
                const int chromaIndex = (y / 2) * (output.width / 2) + x / 2;
                output.chromaBlue()[chromaIndex] = sourceRow[pairStart + 1];
                output.chromaRed()[chromaIndex] = sourceRow[pairStart + 3];
            }
        }
    }
}

bool convertCameraPlanesToI420(const CameraPlanes& source, int rotationDegrees, VideoFrameI420& output) {
    const auto planeHolds = [](std::span<const std::uint8_t> plane, int rows, int rowStride, int columns, int pixelStride) {
        // Last byte read: (rows - 1) * rowStride + (columns - 1) * pixelStride.
        return rows > 0 && columns > 0 && rowStride > 0 && pixelStride > 0 &&
               static_cast<std::int64_t>(rows - 1) * rowStride + static_cast<std::int64_t>(columns - 1) * pixelStride <
                   static_cast<std::int64_t>(plane.size());
    };
    const int width = source.width, height = source.height;
    const int chromaWidth = (width + 1) / 2, chromaHeight = (height + 1) / 2;
    const auto outputBytes = static_cast<std::size_t>(output.width) * static_cast<std::size_t>(output.height) +
                             2 * static_cast<std::size_t>(output.width / 2) * static_cast<std::size_t>(output.height / 2);
    if (width < 2 || height < 2 || output.width < 2 || output.height < 2 || output.planes.size() < outputBytes || source.chromaPixelStride > 4 ||
        !planeHolds(source.luma, height, source.lumaRowStride, width, 1) ||
        !planeHolds(source.chromaBlue, chromaHeight, source.chromaRowStride, chromaWidth, source.chromaPixelStride) ||
        !planeHolds(source.chromaRed, chromaHeight, source.chromaRowStride, chromaWidth, source.chromaPixelStride) ||
        (rotationDegrees != 0 && rotationDegrees != 90 && rotationDegrees != 180 && rotationDegrees != 270)) {
        return false;
    }
    const bool sideways = rotationDegrees == 90 || rotationDegrees == 270;
    const int uprightWidth = sideways ? height : width, uprightHeight = sideways ? width : height;
    // The largest part of the upright picture with the output's proportions, centred.
    const bool uprightIsWider = static_cast<std::int64_t>(uprightWidth) * output.height > static_cast<std::int64_t>(uprightHeight) * output.width;
    const int cropWidth = uprightIsWider ? static_cast<int>(static_cast<std::int64_t>(uprightHeight) * output.width / output.height) : uprightWidth;
    const int cropHeight = uprightIsWider ? uprightHeight : static_cast<int>(static_cast<std::int64_t>(uprightWidth) * output.height / output.width);
    const int cropLeft = (uprightWidth - cropWidth) / 2, cropTop = (uprightHeight - cropHeight) / 2;
    // Output pixel -> upright picture -> the sensor's pixel.
    const auto sensorPosition = [&](int x, int y, int& sensorX, int& sensorY) {
        const int uprightX = cropLeft + x * cropWidth / output.width, uprightY = cropTop + y * cropHeight / output.height;
        switch (rotationDegrees) {
            case 90: sensorX = uprightY; sensorY = height - 1 - uprightX; break;
            case 180: sensorX = width - 1 - uprightX; sensorY = height - 1 - uprightY; break;
            case 270: sensorX = width - 1 - uprightY; sensorY = uprightX; break;
            default: sensorX = uprightX; sensorY = uprightY; break;
        }
    };
    for (int y = 0; y < output.height; ++y) {
        for (int x = 0; x < output.width; ++x) {
            int sensorX = 0, sensorY = 0;
            sensorPosition(x, y, sensorX, sensorY);
            output.luma()[y * output.width + x] = source.luma[static_cast<std::size_t>(sensorY * source.lumaRowStride + sensorX)];
            if ((x % 2) == 0 && (y % 2) == 0 && x / 2 < output.width / 2 && y / 2 < output.height / 2) {
                const auto chromaOffset = static_cast<std::size_t>((sensorY / 2) * source.chromaRowStride + (sensorX / 2) * source.chromaPixelStride);
                const int chromaIndex = (y / 2) * (output.width / 2) + x / 2;
                output.chromaBlue()[chromaIndex] = source.chromaBlue[chromaOffset];
                output.chromaRed()[chromaIndex] = source.chromaRed[chromaOffset];
            }
        }
    }
    return true;
}

void convertI420ToRgb(const VideoFrameI420& frame, RgbImage& output) {
    output.width = frame.width;
    output.height = frame.height;
    output.pixels.resize(static_cast<std::size_t>(frame.width * frame.height));
    for (int y = 0; y < frame.height; ++y) {
        for (int x = 0; x < frame.width; ++x) {
            const int chromaIndex = (y / 2) * (frame.width / 2) + x / 2;
            output.pixels[static_cast<std::size_t>(y * frame.width + x)] =
                rgbFromYuv(frame.luma()[y * frame.width + x], frame.chromaBlue()[chromaIndex], frame.chromaRed()[chromaIndex]);
        }
    }
}

// ---------------- Encoder ----------------

VideoEncoder::VideoEncoder(const VideoQuality& quality) : encoderQuality(quality), codec(std::make_unique<vpx_codec_ctx>()) {
    vpx_codec_enc_cfg_t configuration{};
    if (vpx_codec_enc_config_default(vpx_codec_vp8_cx(), &configuration, 0) != VPX_CODEC_OK) {
        throw std::runtime_error("VP8 encoder configuration failed");
    }
    configuration.g_w = static_cast<unsigned>(quality.width);
    configuration.g_h = static_cast<unsigned>(quality.height);
    configuration.g_timebase = {1, quality.framesPerSecond};
    configuration.rc_target_bitrate = static_cast<unsigned>(videoBitrateKilobitsPerSecond(quality));
    configuration.rc_end_usage = VPX_CBR;               // steady bitrate for the constant-rate sender
    configuration.g_lag_in_frames = 0;                  // no look-ahead: lowest delay
    configuration.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
    configuration.g_threads = 2;
    configuration.kf_mode = VPX_KF_AUTO;
    configuration.kf_max_dist = static_cast<unsigned>(quality.framesPerSecond * 3);  // recover from loss within 3 s
    configuration.rc_buf_initial_sz = 500;
    configuration.rc_buf_optimal_sz = 600;
    configuration.rc_buf_sz = 1000;
    configuration.rc_dropframe_thresh = 30;              // skip a frame rather than overshoot after a big change
    if (vpx_codec_enc_init(codec.get(), vpx_codec_vp8_cx(), &configuration, 0) != VPX_CODEC_OK) {
        throw std::runtime_error("VP8 encoder could not start");
    }
    vpx_codec_control(codec.get(), VP8E_SET_CPUUSED, -8);  // fastest real-time speed
    vpx_codec_control(codec.get(), VP8E_SET_MAX_INTRA_BITRATE_PCT, 300);  // keep key frames from bursting
    logInfo("Video encoder: {}x{} at {} frames/s, {} kbit/s", quality.width, quality.height, quality.framesPerSecond,
            configuration.rc_target_bitrate);
}

VideoEncoder::~VideoEncoder() { vpx_codec_destroy(codec.get()); }

bool VideoEncoder::encode(const VideoFrameI420& frame, bool forceKeyframe, std::vector<std::uint8_t>& encodedOut,
                          bool& isKeyframeOut) {
    encodedOut.clear();
    isKeyframeOut = false;
    if (frame.width != encoderQuality.width || frame.height != encoderQuality.height) return false;
    vpx_image_t image{};
    vpx_img_wrap(&image, VPX_IMG_FMT_I420, static_cast<unsigned>(frame.width), static_cast<unsigned>(frame.height), 1,
                 const_cast<std::uint8_t*>(frame.planes.data()));
    if (vpx_codec_encode(codec.get(), &image, frameCounter++, 1, forceKeyframe ? VPX_EFLAG_FORCE_KF : 0, VPX_DL_REALTIME) !=
        VPX_CODEC_OK) {
        logError("VP8 encoding failed: {}", vpx_codec_error(codec.get()));
        return false;
    }
    vpx_codec_iter_t iterator = nullptr;
    while (const vpx_codec_cx_pkt_t* packet = vpx_codec_get_cx_data(codec.get(), &iterator)) {
        if (packet->kind != VPX_CODEC_CX_FRAME_PKT) continue;
        const auto* bytes = static_cast<const std::uint8_t*>(packet->data.frame.buf);
        encodedOut.insert(encodedOut.end(), bytes, bytes + packet->data.frame.sz);
        isKeyframeOut = isKeyframeOut || (packet->data.frame.flags & VPX_FRAME_IS_KEY) != 0;
    }
    return true;
}

// ---------------- Decoder ----------------

VideoDecoder::VideoDecoder() : codec(std::make_unique<vpx_codec_ctx>()) {
    vpx_codec_dec_cfg_t configuration{};
    configuration.threads = 2;
    if (vpx_codec_dec_init(codec.get(), vpx_codec_vp8_dx(), &configuration, 0) != VPX_CODEC_OK) {
        throw std::runtime_error("VP8 decoder could not start");
    }
}

VideoDecoder::~VideoDecoder() { vpx_codec_destroy(codec.get()); }

bool VideoDecoder::decode(std::span<const std::uint8_t> encodedFrame, RgbImage& output) {
    // The declared size is checked before decoding, so a hostile stream cannot make the decoder allocate huge frames.
    vpx_codec_stream_info_t streamInfo{};
    streamInfo.sz = sizeof streamInfo;
    if (!encodedFrame.empty() &&
        vpx_codec_peek_stream_info(vpx_codec_vp8_dx(), encodedFrame.data(), static_cast<unsigned>(encodedFrame.size()), &streamInfo) ==
            VPX_CODEC_OK &&
        streamInfo.is_kf && (streamInfo.w > maximumDecodedDimension || streamInfo.h > maximumDecodedDimension)) {
        return false;
    }
    if (encodedFrame.empty() ||
        vpx_codec_decode(codec.get(), encodedFrame.data(), static_cast<unsigned>(encodedFrame.size()), nullptr, 0) != VPX_CODEC_OK) {
        return false;
    }
    vpx_codec_iter_t iterator = nullptr;
    const vpx_image_t* image = vpx_codec_get_frame(codec.get(), &iterator);
    if (image == nullptr || image->fmt != VPX_IMG_FMT_I420 || image->d_w == 0 || image->d_h == 0 ||
        image->d_w > maximumDecodedDimension || image->d_h > maximumDecodedDimension) {
        return false;
    }
    const int width = static_cast<int>(image->d_w), height = static_cast<int>(image->d_h);
    output.width = width;
    output.height = height;
    output.pixels.resize(static_cast<std::size_t>(width * height));
    for (int y = 0; y < height; ++y) {
        const std::uint8_t* lumaRow = image->planes[VPX_PLANE_Y] + static_cast<std::ptrdiff_t>(y) * image->stride[VPX_PLANE_Y];
        const std::uint8_t* blueRow = image->planes[VPX_PLANE_U] + static_cast<std::ptrdiff_t>(y / 2) * image->stride[VPX_PLANE_U];
        const std::uint8_t* redRow = image->planes[VPX_PLANE_V] + static_cast<std::ptrdiff_t>(y / 2) * image->stride[VPX_PLANE_V];
        for (int x = 0; x < width; ++x) {
            output.pixels[static_cast<std::size_t>(y * width + x)] = rgbFromYuv(lumaRow[x], blueRow[x / 2], redRow[x / 2]);
        }
    }
    return true;
}
