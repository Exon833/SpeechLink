// SpeechLink - reading pictures from a camera through Video4Linux2 (the kernel's camera interface).
// SPDX-License-Identifier: GPL-3.0-or-later
//
// No library is needed: the camera is opened only while the person's "Camera on" box is ticked, and
// pictures are taken with the kernel's memory-mapped streaming (VIDIOC_REQBUFS/QBUF/DQBUF + poll).
// YUYV is requested because nearly every webcam offers it; each picture is converted to I420 at the
// chosen size.
#pragma once

#include "Video/VideoCodec.hpp"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct CameraDevice {
    std::string devicePath;  // e.g. /dev/video0 (stays on this computer)
    std::string name;        // e.g. "Brio 500"
};

// Cameras that can capture pictures (metadata nodes and other non-picture devices are left out).
std::vector<CameraDevice> listCameras();

class CameraCapture {
public:
    CameraCapture(std::string devicePath, const VideoQuality& quality);  // starts at once, in the background
    ~CameraCapture();                                                    // waits at most about 200 ms
    CameraCapture(const CameraCapture&) = delete;
    CameraCapture& operator=(const CameraCapture&) = delete;

    // Copies the newest picture if it is newer than lastSeenNumber; returns false otherwise.
    bool newestFrame(VideoFrameI420& frameOut, std::uint64_t& lastSeenNumber);
    std::string problem();  // empty while the camera works

private:
    void captureUntilStopped();
    const std::string devicePath;
    const VideoQuality quality;
    std::atomic<bool> stopRequested = false;
    std::mutex frameMutex;
    VideoFrameI420 newest;          // guarded by frameMutex
    std::uint64_t newestNumber = 0; // guarded by frameMutex
    std::string problemText;        // guarded by frameMutex
    std::thread captureThread;      // declared last: starts after everything above is ready
};
