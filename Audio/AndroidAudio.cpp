// SpeechLink - Android sound through AAudio: the default microphone and speaker (AudioDevice), listing the
// phone's microphones and recording from a chosen one (MicrophoneSources). The Android counterpart of
// AudioDevice.cpp (PortAudio) and MicrophoneSources.cpp (PulseAudio). SPDX-License-Identifier: GPL-3.0-or-later
//
// Blocking reads and writes, as on Linux: reading one 20 ms microphone frame paces the call loop.
// The microphone uses the voice-communication preset, so the phone's echo cancellation and noise
// suppression work while the loudspeaker plays the call.
#include "Audio/AudioDevice.hpp"
#include "Audio/MicrophoneSources.hpp"

#include "Android/AndroidPlatform.hpp"
#include "Functions/DebugLog.hpp"

#include <aaudio/AAudio.h>
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace {

constexpr std::size_t maximumQueuedCaptureFrames = 5;  // 100 ms; older frames are dropped to keep delay low
constexpr std::int64_t nanosecondsPerMillisecond = 1'000'000;

// Opens a mono 48 kHz float stream; deviceId 0 means the phone's choice. Throws with a readable reason.
AAudioStream* openStream(bool forMicrophone, int deviceId) {
    AAudioStreamBuilder* builder = nullptr;
    if (AAudio_createStreamBuilder(&builder) != AAUDIO_OK) throw std::runtime_error("Cannot start the audio system");
    AAudioStreamBuilder_setDirection(builder, forMicrophone ? AAUDIO_DIRECTION_INPUT : AAUDIO_DIRECTION_OUTPUT);
    AAudioStreamBuilder_setDeviceId(builder, deviceId == 0 ? AAUDIO_UNSPECIFIED : deviceId);
    AAudioStreamBuilder_setSampleRate(builder, audioSampleRate);
    AAudioStreamBuilder_setChannelCount(builder, 1);
    AAudioStreamBuilder_setFormat(builder, AAUDIO_FORMAT_PCM_FLOAT);
    AAudioStreamBuilder_setSharingMode(builder, AAUDIO_SHARING_MODE_SHARED);
    AAudioStreamBuilder_setPerformanceMode(builder, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
    if (forMicrophone) {
        AAudioStreamBuilder_setInputPreset(builder, AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION);
    } else {
        AAudioStreamBuilder_setUsage(builder, AAUDIO_USAGE_VOICE_COMMUNICATION);
        AAudioStreamBuilder_setContentType(builder, AAUDIO_CONTENT_TYPE_SPEECH);
    }
    AAudioStream* stream = nullptr;
    const aaudio_result_t result = AAudioStreamBuilder_openStream(builder, &stream);
    AAudioStreamBuilder_delete(builder);
    if (result != AAUDIO_OK) {
        const bool noPermission = forMicrophone && AndroidPlatform::application() != nullptr &&
                                  !AndroidPlatform::hasPermission("android.permission.RECORD_AUDIO");
        throw std::runtime_error(std::format("{}: {}", forMicrophone ? "Cannot open the microphone" : "Cannot open the speaker",
                                             noPermission ? "SpeechLink may not use the microphone (allow it in Android's app settings)"
                                                          : AAudio_convertResultToText(result)));
    }
    if (AAudioStream_requestStart(stream) != AAUDIO_OK) {
        AAudioStream_close(stream);
        throw std::runtime_error(forMicrophone ? "Cannot start the microphone" : "Cannot start the speaker");
    }
    logInfo("{} opened: device {}, {} Hz", forMicrophone ? "Microphone" : "Speaker", AAudioStream_getDeviceId(stream),
            AAudioStream_getSampleRate(stream));
    return stream;
}

// Reads exactly one frame, waiting up to 500 ms. Returns AAUDIO_OK, or the error (AAUDIO_ERROR_TIMEOUT if
// the microphone stayed silent that long); the frame is then silence.
aaudio_result_t readWholeFrame(AAudioStream* stream, VoiceFrame& frameOut) {
    int filled = 0;
    while (filled < samplesPerVoiceFrame) {
        const aaudio_result_t read = AAudioStream_read(stream, frameOut.data() + filled, samplesPerVoiceFrame - filled,
                                                       500 * nanosecondsPerMillisecond);
        if (read <= 0) {
            if (read < 0) logError("Microphone read failed: {}", AAudio_convertResultToText(read));
            frameOut.fill(0.0f);
            return read < 0 ? read : AAUDIO_ERROR_TIMEOUT;
        }
        filled += read;
    }
    return AAUDIO_OK;
}

// Android disconnects a stream whenever the sound is routed elsewhere (the call starting, a headset plugged
// in or pulled out); the fix is to open it again. True if that worked.
bool reopenAfterDisconnect(aaudio_result_t result, void*& stream, bool forMicrophone, int deviceId) {
    if (result != AAUDIO_ERROR_DISCONNECTED) return false;
    AAudioStream_close(static_cast<AAudioStream*>(stream));
    stream = nullptr;
    try {
        stream = openStream(forMicrophone, deviceId);
        logInfo("{} reopened after Android moved the sound", forMicrophone ? "Microphone" : "Speaker");
        return true;
    } catch (const std::exception& problem) {
        logError("{}", problem.what());
        return false;
    }
}

}  // namespace

AudioDevice::AudioDevice() {
    inputStream = openStream(true, 0);
    try {
        outputStream = openStream(false, 0);
        // Two frames of silence ahead, so the first speaker write never starves.
        const VoiceFrame silence{};
        writeSpeakerFrame(silence);
        writeSpeakerFrame(silence);
    } catch (...) {
        closeStreams();
        throw;
    }
}

void AudioDevice::closeStreams() {
    for (void* stream : {inputStream, outputStream}) {
        if (stream != nullptr) AAudioStream_close(static_cast<AAudioStream*>(stream));  // stops at once, no draining
    }
    inputStream = outputStream = nullptr;
}

AudioDevice::~AudioDevice() {
    if (inputStream != nullptr) microphoneOverflowCount = static_cast<unsigned long>(std::max(0, AAudioStream_getXRunCount(static_cast<AAudioStream*>(inputStream))));
    if (outputStream != nullptr) speakerUnderflowCount = static_cast<unsigned long>(std::max(0, AAudioStream_getXRunCount(static_cast<AAudioStream*>(outputStream))));
    closeStreams();
    if (microphoneOverflowCount + speakerUnderflowCount > 0) {
        logDebug("Audio glitches during call: {} microphone overflows, {} speaker underflows", microphoneOverflowCount,
                 speakerUnderflowCount);
    }
}

bool AudioDevice::readMicrophoneFrame(VoiceFrame& frameOut) {
    const aaudio_result_t result = readWholeFrame(static_cast<AAudioStream*>(inputStream), frameOut);
    return result == AAUDIO_OK || reopenAfterDisconnect(result, inputStream, true, 0);
}

bool AudioDevice::writeSpeakerFrame(const VoiceFrame& frame) {
    // Waits at most 40 ms for room; whatever does not fit is dropped rather than letting the delay grow.
    const aaudio_result_t written = AAudioStream_write(static_cast<AAudioStream*>(outputStream), frame.data(), samplesPerVoiceFrame,
                                                       40 * nanosecondsPerMillisecond);
    if (written >= 0) return true;
    logError("Speaker write failed: {}", AAudio_convertResultToText(written));
    return reopenAfterDisconnect(written, outputStream, false, 0);
}

std::vector<MicrophoneSource> listMicrophoneSources(std::size_t maximumCount) {
    auto microphones = AndroidPlatform::listMicrophones();
    // Sorted by id, which stays the same while the device is connected.
    std::sort(microphones.begin(), microphones.end(), [](const auto& left, const auto& right) { return left.deviceId < right.deviceId; });
    std::vector<MicrophoneSource> sources;
    for (const auto& [deviceId, description] : microphones) {
        if (sources.size() == maximumCount) break;
        sources.push_back({std::to_string(deviceId), description.empty() ? std::format("Microphone {}", sources.size() + 1) : description});
    }
    return sources;
}

NamedMicrophoneCapture::NamedMicrophoneCapture(std::string internalName) : state(std::make_shared<SharedState>()) {
    std::thread(&NamedMicrophoneCapture::recordUntilStopped, std::move(internalName), state).detach();
}

NamedMicrophoneCapture::~NamedMicrophoneCapture() {
    state->stopRequested = true;  // the thread notices within one 20 ms frame, or when a stuck device returns
}

bool NamedMicrophoneCapture::takeFrame(VoiceFrame& frameOut) {
    std::lock_guard lock(state->framesMutex);
    if (state->frames.empty()) return false;
    frameOut = state->frames.front();
    state->frames.pop_front();
    return true;
}

void NamedMicrophoneCapture::recordUntilStopped(std::string internalName, std::shared_ptr<SharedState> state) {
    int deviceId = 0;
    const auto [end, error] = std::from_chars(internalName.data(), internalName.data() + internalName.size(), deviceId);
    if (error != std::errc() || end != internalName.data() + internalName.size() || deviceId <= 0) {
        logError("Not a microphone id: '{}'", internalName);
        return;
    }
    void* stream = nullptr;
    try {
        stream = openStream(true, deviceId);
    } catch (const std::exception& problem) {
        logError("Cannot record from microphone {}: {}", deviceId, problem.what());
        return;
    }
    logInfo("Recording from extra microphone {} for listeners who chose it", deviceId);
    VoiceFrame frame{};
    while (!state->stopRequested) {
        const aaudio_result_t result = readWholeFrame(static_cast<AAudioStream*>(stream), frame);
        if (result != AAUDIO_OK && !reopenAfterDisconnect(result, stream, true, deviceId)) {
            logError("Microphone {} stopped", deviceId);
            break;
        }
        std::lock_guard lock(state->framesMutex);
        state->frames.push_back(frame);
        while (state->frames.size() > maximumQueuedCaptureFrames) state->frames.pop_front();
    }
    if (stream != nullptr) AAudioStream_close(static_cast<AAudioStream*>(stream));
    logInfo("Stopped recording from extra microphone {}", deviceId);
}
