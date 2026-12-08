// SpeechLink - reading pictures from a phone camera through the NDK Camera2 API (ACameraManager and an
// AImageReader in YUV_420_888). The Android counterpart of CameraCapture.cpp (Video4Linux2).
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The camera is open only while "Camera on" is ticked. Pictures are turned upright for the way the phone
// is held, cropped to the chosen size and passed on no faster than the chosen frame rate.
#include "Video/CameraCapture.hpp"

#include "Android/AndroidPlatform.hpp"
#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <camera/NdkCameraCaptureSession.h>
#include <camera/NdkCameraDevice.h>
#include <camera/NdkCameraManager.h>
#include <camera/NdkCameraMetadata.h>
#include <chrono>
#include <media/NdkImageReader.h>

namespace {

constexpr char cameraPermission[] = "android.permission.CAMERA";
constexpr int largestCaptureArea = 1920 * 1440;  // larger pictures only cost time: they are scaled down anyway

std::uint8_t lensFacing(const ACameraMetadata* characteristics) {
    ACameraMetadata_const_entry entry{};
    if (ACameraMetadata_getConstEntry(characteristics, ACAMERA_LENS_FACING, &entry) != ACAMERA_OK || entry.count < 1) {
        return ACAMERA_LENS_FACING_EXTERNAL;
    }
    return entry.data.u8[0];
}

int sensorOrientation(const ACameraMetadata* characteristics) {
    ACameraMetadata_const_entry entry{};
    if (ACameraMetadata_getConstEntry(characteristics, ACAMERA_SENSOR_ORIENTATION, &entry) != ACAMERA_OK || entry.count < 1) return 0;
    return ((entry.data.i32[0] % 360) + 360) % 360;
}

// The smallest picture size whose short side covers the output in either orientation; otherwise the largest.
void chooseCaptureSize(const ACameraMetadata* characteristics, const VideoQuality& quality, int& widthOut, int& heightOut) {
    ACameraMetadata_const_entry entry{};
    widthOut = heightOut = 0;
    if (ACameraMetadata_getConstEntry(characteristics, ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS, &entry) != ACAMERA_OK) return;
    const int needed = std::max(quality.width, quality.height);
    int bestWidth = 0, bestHeight = 0, largestWidth = 0, largestHeight = 0;
    for (std::uint32_t index = 0; index + 3 < entry.count; index += 4) {  // format, width, height, direction
        const std::int32_t* configuration = entry.data.i32 + index;
        if (configuration[0] != AIMAGE_FORMAT_YUV_420_888 || configuration[3] != ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS_OUTPUT) continue;
        const int width = configuration[1], height = configuration[2];
        if (width < 2 || height < 2 || width > largestCaptureArea / height) continue;
        if (width * height > largestWidth * largestHeight) {
            largestWidth = width;
            largestHeight = height;
        }
        if (std::min(width, height) >= needed && (bestWidth == 0 || width * height < bestWidth * bestHeight)) {
            bestWidth = width;
            bestHeight = height;
        }
    }
    widthOut = bestWidth != 0 ? bestWidth : largestWidth;
    heightOut = bestWidth != 0 ? bestHeight : largestHeight;
}

// Called on the camera service's threads when the camera is taken away (another app, unplugged, error).
void markLost(void* lost, ACameraDevice*) { static_cast<std::atomic<bool>*>(lost)->store(true); }
void markFailed(void* lost, ACameraDevice*, int) { static_cast<std::atomic<bool>*>(lost)->store(true); }
void ignoreSessionState(void*, ACameraCaptureSession*) {}

}  // namespace

std::vector<CameraDevice> listCameras() {
    std::vector<CameraDevice> cameras;
    ACameraManager* manager = ACameraManager_create();
    ACameraIdList* identifiers = nullptr;
    if (manager != nullptr && ACameraManager_getCameraIdList(manager, &identifiers) == ACAMERA_OK) {
        for (int index = 0; index < identifiers->numCameras; ++index) {
            ACameraMetadata* characteristics = nullptr;
            if (ACameraManager_getCameraCharacteristics(manager, identifiers->cameraIds[index], &characteristics) != ACAMERA_OK) continue;
            const std::uint8_t facing = lensFacing(characteristics);
            ACameraMetadata_free(characteristics);
            std::string name = facing == ACAMERA_LENS_FACING_FRONT  ? "Front camera"
                               : facing == ACAMERA_LENS_FACING_BACK ? "Back camera"
                                                                    : "External camera";
            const auto sameKind = std::count_if(cameras.begin(), cameras.end(), [&](const CameraDevice& camera) { return camera.name.starts_with(name); });
            if (sameKind > 0) name += std::format(" {}", sameKind + 1);
            cameras.push_back({identifiers->cameraIds[index], name});
        }
        ACameraManager_deleteCameraIdList(identifiers);
    }
    if (manager != nullptr) ACameraManager_delete(manager);
    return cameras;
}

CameraCapture::CameraCapture(std::string devicePathIn, const VideoQuality& qualityIn)
    : devicePath(std::move(devicePathIn)), quality(qualityIn), captureThread(&CameraCapture::captureUntilStopped, this) {}

CameraCapture::~CameraCapture() {
    stopRequested = true;  // the capture loop checks every few milliseconds, so this join is short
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
    auto setProblem = [&](const std::string& reason) {
        if (!reason.empty()) logError("Camera {}: {}", devicePath, reason);
        std::lock_guard lock(frameMutex);
        problemText = reason;
    };
    if (!AndroidPlatform::hasPermission(cameraPermission)) {
        AndroidPlatform::requestCameraPermission();
        setProblem("Allow SpeechLink to use the camera (Android is asking).");
        while (!stopRequested && !AndroidPlatform::hasPermission(cameraPermission)) std::this_thread::sleep_for(std::chrono::milliseconds(300));
        if (stopRequested) return;
        setProblem("");
    }
    std::atomic<bool> cameraLost = false;
    ACameraManager* manager = ACameraManager_create();
    ACameraMetadata* characteristics = nullptr;
    AImageReader* reader = nullptr;
    ACameraDevice* device = nullptr;
    ACaptureSessionOutputContainer* outputs = nullptr;
    ACaptureSessionOutput* output = nullptr;
    ACameraOutputTarget* target = nullptr;
    ACaptureRequest* request = nullptr;
    ACameraCaptureSession* session = nullptr;
    do {
        if (manager == nullptr || ACameraManager_getCameraCharacteristics(manager, devicePath.c_str(), &characteristics) != ACAMERA_OK) {
            setProblem("this camera is not available");
            break;
        }
        int captureWidth = 0, captureHeight = 0;
        chooseCaptureSize(characteristics, quality, captureWidth, captureHeight);
        const bool frontFacing = lensFacing(characteristics) == ACAMERA_LENS_FACING_FRONT;
        const int orientation = sensorOrientation(characteristics);
        ANativeWindow* readerWindow = nullptr;
        if (captureWidth == 0 || AImageReader_new(captureWidth, captureHeight, AIMAGE_FORMAT_YUV_420_888, 4, &reader) != AMEDIA_OK ||
            AImageReader_getWindow(reader, &readerWindow) != AMEDIA_OK) {
            setProblem("the camera offers no usable picture size");
            break;
        }
        ACameraDevice_StateCallbacks deviceCallbacks{&cameraLost, markLost, markFailed};
        if (ACameraManager_openCamera(manager, devicePath.c_str(), &deviceCallbacks, &device) != ACAMERA_OK) {
            setProblem("the camera could not be opened (in use by another app?)");
            break;
        }
        ACameraCaptureSession_stateCallbacks sessionCallbacks{nullptr, ignoreSessionState, ignoreSessionState, ignoreSessionState};
        if (ACaptureSessionOutputContainer_create(&outputs) != ACAMERA_OK || ACaptureSessionOutput_create(readerWindow, &output) != ACAMERA_OK ||
            ACaptureSessionOutputContainer_add(outputs, output) != ACAMERA_OK || ACameraOutputTarget_create(readerWindow, &target) != ACAMERA_OK ||
            ACameraDevice_createCaptureRequest(device, TEMPLATE_RECORD, &request) != ACAMERA_OK ||
            ACaptureRequest_addTarget(request, target) != ACAMERA_OK ||
            ACameraDevice_createCaptureSession(device, outputs, &sessionCallbacks, &session) != ACAMERA_OK ||
            ACameraCaptureSession_setRepeatingRequest(session, nullptr, 1, &request, nullptr) != ACAMERA_OK) {
            setProblem("the camera could not start streaming");
            break;
        }
        logInfo("Camera {} ({} facing, sensor turned {} degrees): {}x{}, sending {}x{} at {} frames/s", devicePath,
                frontFacing ? "front" : "back", orientation, captureWidth, captureHeight, quality.width, quality.height,
                quality.framesPerSecond);

        VideoFrameI420 converted;
        converted.resize(quality.width, quality.height);
        const auto frameInterval = std::chrono::microseconds(1'000'000 / std::max(1, quality.framesPerSecond));
        auto lastFrameTime = std::chrono::steady_clock::time_point{};
        auto lastRotationCheck = std::chrono::steady_clock::time_point{};
        int rotation = 0;
        while (!stopRequested) {
            if (cameraLost) {
                setProblem("the camera was taken away (another app, or an error)");
                break;
            }
            AImage* image = nullptr;
            if (AImageReader_acquireLatestImage(reader, &image) != AMEDIA_OK || image == nullptr) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now - lastFrameTime < frameInterval - std::chrono::milliseconds(5)) {  // faster than chosen: skipped
                AImage_delete(image);
                continue;
            }
            lastFrameTime = now;
            if (now - lastRotationCheck > std::chrono::milliseconds(500)) {  // the phone may have been turned
                // Android's computeRelativeRotation: the screen's turn counts the other way for back cameras.
                const int screen = AndroidPlatform::displayRotationDegrees();
                rotation = frontFacing ? (orientation - screen + 360) % 360 : (orientation + screen) % 360;
                lastRotationCheck = now;
            }
            CameraPlanes planes;
            std::uint8_t* planeData[3] = {};
            int planeLength[3] = {}, rowStride[3] = {}, pixelStride[3] = {};
            bool readable = AImage_getWidth(image, &planes.width) == AMEDIA_OK && AImage_getHeight(image, &planes.height) == AMEDIA_OK;
            for (int plane = 0; plane < 3 && readable; ++plane) {
                readable = AImage_getPlaneData(image, plane, &planeData[plane], &planeLength[plane]) == AMEDIA_OK &&
                           AImage_getPlaneRowStride(image, plane, &rowStride[plane]) == AMEDIA_OK &&
                           AImage_getPlanePixelStride(image, plane, &pixelStride[plane]) == AMEDIA_OK && planeData[plane] != nullptr &&
                           planeLength[plane] > 0;
            }
            if (readable && rowStride[1] == rowStride[2] && pixelStride[1] == pixelStride[2]) {
                planes.luma = {planeData[0], static_cast<std::size_t>(planeLength[0])};
                planes.chromaBlue = {planeData[1], static_cast<std::size_t>(planeLength[1])};
                planes.chromaRed = {planeData[2], static_cast<std::size_t>(planeLength[2])};
                planes.lumaRowStride = rowStride[0];
                planes.chromaRowStride = rowStride[1];
                planes.chromaPixelStride = pixelStride[1];
                readable = convertCameraPlanesToI420(planes, rotation, converted);
            } else {
                readable = false;
            }
            AImage_delete(image);
            if (!readable) continue;  // a damaged picture is skipped
            std::lock_guard lock(frameMutex);
            std::swap(newest, converted);
            if (converted.planes.empty()) converted.resize(quality.width, quality.height);
            ++newestNumber;
            problemText.clear();
        }
    } while (false);
    if (session != nullptr) {
        ACameraCaptureSession_stopRepeating(session);
        ACameraCaptureSession_close(session);
    }
    if (request != nullptr) ACaptureRequest_free(request);
    if (target != nullptr) ACameraOutputTarget_free(target);
    if (outputs != nullptr) ACaptureSessionOutputContainer_free(outputs);
    if (output != nullptr) ACaptureSessionOutput_free(output);
    if (device != nullptr) ACameraDevice_close(device);
    if (reader != nullptr) AImageReader_delete(reader);
    if (characteristics != nullptr) ACameraMetadata_free(characteristics);
    if (manager != nullptr) ACameraManager_delete(manager);
    logInfo("Camera {} closed", devicePath);
}
