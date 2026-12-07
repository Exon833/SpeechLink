// SpeechLink - listing the computer's microphones and recording from a chosen one.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "Audio/MicrophoneSources.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <chrono>
#include <string_view>
#include <pulse/pulseaudio.h>
#include <pulse/simple.h>

namespace {

constexpr std::size_t maximumQueuedCaptureFrames = 5;  // 100 ms; older frames are dropped to keep delay low

void collectSource(pa_context*, const pa_source_info* info, int endOfList, void* userData) {
    if (endOfList != 0 || info == nullptr || info->name == nullptr) return;
    // Never offer a recording of the speakers.
    if (info->monitor_of_sink != PA_INVALID_INDEX || std::string_view(info->name).ends_with(".monitor")) return;
    auto& sources = *static_cast<std::vector<MicrophoneSource>*>(userData);
    // The internal name is never shown or sent; a source without a description gets a neutral one later.
    sources.push_back({info->name, info->description != nullptr ? info->description : ""});
}

}  // namespace

std::vector<MicrophoneSource> listMicrophoneSources(std::size_t maximumCount) {
    std::vector<MicrophoneSource> sources;
    pa_mainloop* mainloop = pa_mainloop_new();
    if (mainloop == nullptr) return sources;
    pa_context* context = pa_context_new(pa_mainloop_get_api(mainloop), "SpeechLink");
    if (context != nullptr && pa_context_connect(context, nullptr, PA_CONTEXT_NOAUTOSPAWN, nullptr) >= 0) {
        // Non-blocking iterations with a deadline, so a stuck sound server cannot hang the call.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        pa_operation* listing = nullptr;
        while (std::chrono::steady_clock::now() < deadline) {
            if (pa_mainloop_iterate(mainloop, 0, nullptr) < 0) break;
            if (listing == nullptr) {
                const pa_context_state_t state = pa_context_get_state(context);
                if (state == PA_CONTEXT_READY) listing = pa_context_get_source_info_list(context, collectSource, &sources);
                if (!PA_CONTEXT_IS_GOOD(state) || (state == PA_CONTEXT_READY && listing == nullptr)) break;
            } else if (pa_operation_get_state(listing) != PA_OPERATION_RUNNING) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        if (listing != nullptr) {
            if (pa_operation_get_state(listing) == PA_OPERATION_RUNNING) {
                pa_operation_cancel(listing);
                sources.clear();  // incomplete list
                logWarning("The sound server did not list its microphones in time");
            }
            pa_operation_unref(listing);
        }
        pa_context_disconnect(context);
    }
    if (context != nullptr) pa_context_unref(context);
    pa_mainloop_free(mainloop);
    std::sort(sources.begin(), sources.end(),
              [](const MicrophoneSource& left, const MicrophoneSource& right) { return left.internalName < right.internalName; });
    if (sources.size() > maximumCount) sources.resize(maximumCount);
    for (std::size_t index = 0; index < sources.size(); ++index) {
        if (sources[index].description.empty()) sources[index].description = std::format("Microphone {}", index + 1);
    }
    return sources;
}

NamedMicrophoneCapture::NamedMicrophoneCapture(std::string internalName) : state(std::make_shared<SharedState>()) {
    std::thread(&NamedMicrophoneCapture::recordUntilStopped, std::move(internalName), state).detach();
}

NamedMicrophoneCapture::~NamedMicrophoneCapture() {
    state->stopRequested = true;  // the thread notices within one 20 ms fragment, or when a stuck device returns
}

bool NamedMicrophoneCapture::takeFrame(VoiceFrame& frameOut) {
    std::lock_guard lock(state->framesMutex);
    if (state->frames.empty()) return false;
    frameOut = state->frames.front();
    state->frames.pop_front();
    return true;
}

void NamedMicrophoneCapture::recordUntilStopped(std::string internalName, std::shared_ptr<SharedState> state) {
    const pa_sample_spec format{PA_SAMPLE_FLOAT32NE, audioSampleRate, 1};
    pa_buffer_attr buffering{};
    buffering.maxlength = static_cast<std::uint32_t>(-1);
    buffering.fragsize = static_cast<std::uint32_t>(samplesPerVoiceFrame * sizeof(float));  // 20 ms
    int error = 0;
    pa_simple* stream = pa_simple_new(nullptr, "SpeechLink", PA_STREAM_RECORD, internalName.c_str(), "Shared microphone",
                                      &format, nullptr, &buffering, &error);
    if (stream == nullptr) {
        logError("Cannot record from microphone '{}': {}", internalName, pa_strerror(error));
        return;
    }
    logInfo("Recording from extra microphone '{}' for listeners who chose it", internalName);
    VoiceFrame frame{};
    while (!state->stopRequested) {
        if (pa_simple_read(stream, frame.data(), frame.size() * sizeof(float), &error) < 0) {
            logError("Microphone '{}' stopped: {}", internalName, pa_strerror(error));
            break;
        }
        std::lock_guard lock(state->framesMutex);
        state->frames.push_back(frame);
        while (state->frames.size() > maximumQueuedCaptureFrames) state->frames.pop_front();
    }
    pa_simple_free(stream);
    logInfo("Stopped recording from extra microphone '{}'", internalName);
}
