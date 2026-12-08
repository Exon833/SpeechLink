// SpeechLink - the camera side of a call. SPDX-License-Identifier: GPL-3.0-or-later
//
// The video thread, every few milliseconds:
// - opens the camera only while "Camera on" is ticked, and shows its picture as the own preview;
// - encodes (VP8) only while at least one allowed viewer is watching, and hands the fragments to a
//   constant-rate pacer, which sends them (and padding) to the host, or as host to each allowed viewer;
// - decodes the camera this person is watching and shows it.
#include "Functions/CallWorker.hpp"

#include "Functions/DebugLog.hpp"

#include <exception>
#include <utility>

namespace {

constexpr auto videoLoopInterval = std::chrono::milliseconds(5);
constexpr auto previewInterval = std::chrono::milliseconds(66);  // the own preview is redrawn ~15 times a second

// Self-test picture: diagonal stripes that move a little every frame.
void drawTestPicture(VideoFrameI420& frame, const VideoQuality& quality, int frameCounter) {
    if (frame.width != quality.width || frame.height != quality.height) frame.resize(quality.width, quality.height);
    for (int y = 0; y < frame.height; ++y) {
        for (int x = 0; x < frame.width; ++x) frame.luma()[y * frame.width + x] = static_cast<std::uint8_t>((x + y + frameCounter * 4) & 0xFF);
    }
    std::fill(frame.planes.begin() + frame.width * frame.height, frame.planes.end(), std::uint8_t{128});
}

}  // namespace

void CallWorker::setCameraSettings(const CameraSettings& settings) {
    std::lock_guard lock(cameraMutex);
    cameraSettings = settings;
}

void CallWorker::watchCamera(std::uint8_t ownerParticipantId) {
    std::lock_guard lock(cameraMutex);
    watchRequest = ownerParticipantId;
    watchRequestPending = true;
}

// Session thread: passes the window's camera choices to the call.
void CallWorker::synchronizeCamera(CallSession& session) {
    CameraSettings settings;
    bool watchPending = false;
    std::uint8_t watchTarget = noCameraWatched;
    {
        std::lock_guard lock(cameraMutex);
        settings = cameraSettings;
        watchPending = std::exchange(watchRequestPending, false);
        watchTarget = watchRequest;
    }
    if (settings.cameraOn != appliedCameraSettings.cameraOn || settings.allowedViewers != appliedCameraSettings.allowedViewers) {
        session.setLocalCamera(settings.cameraOn, settings.allowedViewers);
        appliedCameraSettings = settings;
    }
    if (watchPending) {
        session.watchCamera(watchTarget);
        std::lock_guard lock(statusMutex);
        status.watchedCamera.reset();
    }
}

void CallWorker::runVideoLoop(CallSession& session) {
    try {
        std::unique_ptr<CameraCapture> camera;
        CameraSettings cameraOpenedWith;
        std::unique_ptr<VideoEncoder> encoder;
        std::unique_ptr<VideoPacer> pacer;
        std::unique_ptr<VideoDecoder> decoder;
        std::uint8_t decoderOwner = noCameraWatched;
        VideoFrameI420 frame;
        std::uint64_t lastCameraFrame = 0;
        std::uint32_t frameNumber = 0;  // keeps counting across camera restarts, so viewers never see old numbers
        bool forceKeyframe = true;
        int testFrameCounter = 0;
        auto nextTestFrame = std::chrono::steady_clock::now();
        auto lastPreview = std::chrono::steady_clock::time_point{};
        while (!stopRequested) {
            const auto now = std::chrono::steady_clock::now();
            CameraSettings settings;
            {
                std::lock_guard lock(cameraMutex);
                settings = cameraSettings;
            }
            // 1. The camera is open only while "Camera on" is ticked.
            if (!settings.cameraOn) {
                camera.reset();
            } else if (!testCamera && (!camera || settings.devicePath != cameraOpenedWith.devicePath ||
                                       !(settings.quality == cameraOpenedWith.quality))) {
                camera.reset();
                if (!settings.devicePath.empty()) camera = std::make_unique<CameraCapture>(settings.devicePath, settings.quality);
                cameraOpenedWith = settings;
                lastCameraFrame = 0;
            }
            bool newFrame = false;
            if (settings.cameraOn && testCamera && now >= nextTestFrame) {
                drawTestPicture(frame, settings.quality, testFrameCounter++);
                nextTestFrame = now + std::chrono::milliseconds(1000 / settings.quality.framesPerSecond);
                newFrame = true;
            } else if (camera) {
                newFrame = camera->newestFrame(frame, lastCameraFrame);
            }

            // 2. Encode only while an allowed viewer is watching; otherwise nothing is sent at all.
            const int watchers = settings.cameraOn ? session.myCameraWatcherCount() : 0;
            if (watchers == 0) {
                encoder.reset();
                pacer.reset();
                forceKeyframe = true;
            }
            if (newFrame) {
                if (now - lastPreview >= previewInterval) {
                    auto preview = std::make_shared<RgbImage>();
                    convertI420ToRgb(frame, *preview);
                    lastPreview = now;
                    std::lock_guard lock(statusMutex);
                    status.ownCameraPreview = std::move(preview);
                }
                if (watchers > 0 && frame.width == settings.quality.width && frame.height == settings.quality.height) {
                    if (!encoder || !(encoder->quality() == settings.quality)) {
                        encoder = std::make_unique<VideoEncoder>(settings.quality);
                        pacer = std::make_unique<VideoPacer>(videoPacketsPerSecond(settings.quality));
                        forceKeyframe = true;
                    }
                    if (session.takeKeyframeRequestForMe()) forceKeyframe = true;
                    std::vector<std::uint8_t> encoded;
                    bool isKeyframe = false;
                    if (encoder->encode(frame, forceKeyframe, encoded, isKeyframe) && !encoded.empty()) {
                        // End-to-end encrypted before it leaves: the host forwards only ciphertext.
                        const auto protectedFrame = session.encryptMyVideoFrame(encoded, frameNumber, isKeyframe);
                        auto fragments = protectedFrame.empty() ? std::vector<VideoPlaintext>{}
                                                                : splitVideoFrame(protectedFrame, frameNumber, isKeyframe);
                        ++frameNumber;
                        if (fragments.empty() || !pacer->queueFrame(std::move(fragments))) {
                            forceKeyframe = true;  // a frame was dropped: viewers need a fresh start
                        } else if (isKeyframe) {
                            forceKeyframe = false;
                        }
                    }
                }
            }
            // 3. Constant-rate sending (fragments first, padding otherwise).
            if (pacer) {
                const auto due = pacer->takeDuePackets(now);
                if (!due.empty()) {
                    std::vector<std::pair<VideoPacket, PeerAddress>> outgoing;
                    {
                        std::lock_guard lock(session.peersMutex);
                        for (const VideoPlaintext& plaintext : due) session.sealMyVideoForViewersLocked(plaintext, outgoing);
                    }
                    for (const auto& [packet, address] : outgoing) session.sendPacket(packet, address);  // outside the lock
                }
            }
            // 4. Decode the camera being watched.
            for (auto& [owner, received] : session.takeReceivedVideoFrames()) {
                if (!decoder || decoderOwner != owner) {
                    decoder = std::make_unique<VideoDecoder>();
                    decoderOwner = owner;
                }
                auto picture = std::make_shared<RgbImage>();
                const auto decrypted = session.decryptVideoFrameFrom(owner, received);
                if (!decrypted) continue;  // no key for it (not allowed, or the key is still on its way)
                if (decoder->decode(*decrypted, *picture)) {
                    std::lock_guard lock(statusMutex);
                    status.watchedCamera = std::move(picture);
                } else {
                    session.requestKeyframeForWatchedCamera();
                }
            }
            {
                std::string cameraProblem = camera ? camera->problem() : std::string();
                if (settings.cameraOn && !testCamera && settings.devicePath.empty()) cameraProblem = "No camera found.";
                std::lock_guard lock(statusMutex);
                status.myCameraWatchers = watchers;
                status.cameraMessage = std::move(cameraProblem);
                if (!settings.cameraOn) status.ownCameraPreview.reset();
            }
            std::this_thread::sleep_for(videoLoopInterval);
        }
    } catch (const std::exception& error) {
        logError("Video stopped: {}", error.what());
        std::lock_guard lock(statusMutex);
        status.cameraMessage = std::format("Video stopped because of an error: {}", error.what());
    }
}
