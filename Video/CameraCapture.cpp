// SpeechLink - reading pictures from a camera through Video4Linux2. SPDX-License-Identifier: GPL-3.0-or-later
#include "Video/CameraCapture.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <linux/videodev2.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {

constexpr unsigned cameraBufferCount = 4;

int retryIoctl(int fileDescriptor, unsigned long request, void* argument) {
    int result = 0;
    do {
        result = ioctl(fileDescriptor, request, argument);
    } while (result == -1 && errno == EINTR);
    return result;
}

std::string fourCharacterCode(std::uint32_t code) {
    return {static_cast<char>(code & 0xFF), static_cast<char>((code >> 8) & 0xFF), static_cast<char>((code >> 16) & 0xFF),
            static_cast<char>((code >> 24) & 0xFF)};
}

}  // namespace

std::vector<CameraDevice> listCameras() {
    std::vector<CameraDevice> cameras;
    std::error_code ignoredError;
    std::vector<std::filesystem::path> paths;
    for (const auto& entry : std::filesystem::directory_iterator("/dev", ignoredError)) {
        if (entry.path().filename().string().starts_with("video")) paths.push_back(entry.path());
    }
    std::sort(paths.begin(), paths.end());
    for (const auto& path : paths) {
        const int fileDescriptor = open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fileDescriptor < 0) continue;
        v4l2_capability capability{};
        if (retryIoctl(fileDescriptor, VIDIOC_QUERYCAP, &capability) == 0) {
            const std::uint32_t caps = (capability.capabilities & V4L2_CAP_DEVICE_CAPS) ? capability.device_caps : capability.capabilities;
            if ((caps & V4L2_CAP_VIDEO_CAPTURE) && (caps & V4L2_CAP_STREAMING)) {
                cameras.push_back({path.string(), std::string(reinterpret_cast<const char*>(capability.card))});
            }
        }
        close(fileDescriptor);
    }
    return cameras;
}

CameraCapture::CameraCapture(std::string devicePathIn, const VideoQuality& qualityIn)
    : devicePath(std::move(devicePathIn)), quality(qualityIn), captureThread(&CameraCapture::captureUntilStopped, this) {}

CameraCapture::~CameraCapture() {
    stopRequested = true;  // the capture loop waits at most 200 ms per poll, so this join is short
    captureThread.join();
}

bool CameraCapture::newestFrame(VideoFrameI420& frameOut, std::uint64_t& lastSeenNumber) {
    std::lock_guard lock(frameMutex);
    if (newestNumber == lastSeenNumber || newest.planes.empty()) return false;
    frameOut = newest;
    lastSeenNumber = newestNumber;
    return true;
}

std::string CameraCapture::problem() {
    std::lock_guard lock(frameMutex);
    return problemText;
}

void CameraCapture::captureUntilStopped() {
    auto fail = [&](const std::string& reason) {
        logError("Camera {}: {}", devicePath, reason);
        std::lock_guard lock(frameMutex);
        problemText = reason;
    };
    const int fileDescriptor = open(devicePath.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fileDescriptor < 0) {
        fail(std::format("cannot open the camera ({})", std::strerror(errno)));
        return;
    }
    struct MappedBuffer {
        void* start = MAP_FAILED;
        std::size_t length = 0;
    };
    std::vector<MappedBuffer> buffers;
    bool streaming = false;
    do {
        v4l2_format format{};
        format.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        format.fmt.pix.width = static_cast<std::uint32_t>(quality.width);
        format.fmt.pix.height = static_cast<std::uint32_t>(quality.height);
        format.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;
        format.fmt.pix.field = V4L2_FIELD_NONE;
        if (retryIoctl(fileDescriptor, VIDIOC_S_FMT, &format) != 0) {
            fail(std::format("the camera refused the picture format ({})", std::strerror(errno)));
            break;
        }
        if (format.fmt.pix.pixelformat != V4L2_PIX_FMT_YUYV || format.fmt.pix.width < 2 || format.fmt.pix.height < 2) {
            fail(std::format("the camera offers {} instead of YUYV pictures", fourCharacterCode(format.fmt.pix.pixelformat)));
            break;
        }
        // YUYV pairs pixels, so an odd width is rounded down: the last pair is never read past the row.
        const int cameraWidth = static_cast<int>(format.fmt.pix.width & ~1u), cameraHeight = static_cast<int>(format.fmt.pix.height);
        const int bytesPerLine = static_cast<int>(std::max(format.fmt.pix.bytesperline, format.fmt.pix.width * 2));
        v4l2_streamparm frameRate{};
        frameRate.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        frameRate.parm.capture.timeperframe = {1, static_cast<std::uint32_t>(quality.framesPerSecond)};
        retryIoctl(fileDescriptor, VIDIOC_S_PARM, &frameRate);  // a camera may pick the nearest rate it supports
        logInfo("Camera {}: {}x{} YUYV, sending {}x{} at {} frames/s", devicePath, cameraWidth, cameraHeight, quality.width,
                quality.height, quality.framesPerSecond);

        v4l2_requestbuffers request{};
        request.count = cameraBufferCount;
        request.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        request.memory = V4L2_MEMORY_MMAP;
        if (retryIoctl(fileDescriptor, VIDIOC_REQBUFS, &request) != 0 || request.count < 2) {
            fail("the camera has no picture buffers");
            break;
        }
        bool mapped = true;
        for (unsigned index = 0; index < request.count && mapped; ++index) {
            v4l2_buffer buffer{};
            buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            buffer.memory = V4L2_MEMORY_MMAP;
            buffer.index = index;
            if (retryIoctl(fileDescriptor, VIDIOC_QUERYBUF, &buffer) != 0) {
                mapped = false;
                break;
            }
            MappedBuffer mapping;
            mapping.length = buffer.length;
            mapping.start = mmap(nullptr, buffer.length, PROT_READ | PROT_WRITE, MAP_SHARED, fileDescriptor, buffer.m.offset);
            buffers.push_back(mapping);
            mapped = mapping.start != MAP_FAILED && retryIoctl(fileDescriptor, VIDIOC_QBUF, &buffer) == 0;
        }
        v4l2_buf_type bufferType = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        if (!mapped || retryIoctl(fileDescriptor, VIDIOC_STREAMON, &bufferType) != 0) {
            fail("the camera could not start streaming");
            break;
        }
        streaming = true;

        VideoFrameI420 converted;
        converted.resize(quality.width, quality.height);
        const std::size_t minimumPictureBytes = static_cast<std::size_t>(bytesPerLine) * static_cast<std::size_t>(cameraHeight);
        while (!stopRequested) {
            pollfd waitEntry{fileDescriptor, POLLIN, 0};
            const int ready = poll(&waitEntry, 1, 200);
            if (ready < 0 && errno != EINTR) {
                fail("waiting for the camera failed");
                break;
            }
            if (ready <= 0) continue;
            v4l2_buffer buffer{};
            buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            buffer.memory = V4L2_MEMORY_MMAP;
            if (retryIoctl(fileDescriptor, VIDIOC_DQBUF, &buffer) != 0) {
                if (errno == EAGAIN) continue;
                fail("the camera stopped delivering pictures (unplugged?)");
                break;
            }
            // Only complete pictures are used; a short or damaged one is skipped.
            if (buffer.index < buffers.size() && buffer.bytesused >= minimumPictureBytes &&
                minimumPictureBytes <= buffers[buffer.index].length && !(buffer.flags & V4L2_BUF_FLAG_ERROR)) {
                convertYuyvToI420(static_cast<const std::uint8_t*>(buffers[buffer.index].start), cameraWidth, cameraHeight,
                                  bytesPerLine, converted);
                std::lock_guard lock(frameMutex);
                std::swap(newest, converted);
                if (converted.planes.empty()) converted.resize(quality.width, quality.height);
                ++newestNumber;
                problemText.clear();
            }
            retryIoctl(fileDescriptor, VIDIOC_QBUF, &buffer);
        }
    } while (false);
    if (streaming) {
        v4l2_buf_type bufferType = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        retryIoctl(fileDescriptor, VIDIOC_STREAMOFF, &bufferType);
    }
    for (const MappedBuffer& mapping : buffers) {
        if (mapping.start != MAP_FAILED) munmap(mapping.start, mapping.length);
    }
    close(fileDescriptor);
    logInfo("Camera {} closed", devicePath);
}
