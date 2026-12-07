// SpeechLink - microphone and speaker access through PortAudio. SPDX-License-Identifier: GPL-3.0-or-later
#include "Audio/AudioDevice.hpp"

#include "Functions/DebugLog.hpp"

#include <portaudio.h>
#include <stdexcept>
#include <string_view>

namespace {

void throwOnPortAudioError(PaError error, const char* action) {
    if (error != paNoError) throw std::runtime_error(std::format("{}: {}", action, Pa_GetErrorText(error)));
}

// Prefers the sound server's devices: they follow the input/output chosen in the desktop's sound
// settings and can be shared. PortAudio's own default can be a raw device such as an HDMI port when
// the ALSA "default" device has no channels in that direction.
PaDeviceIndex chooseDevice(bool forMicrophone) {
    for (const std::string_view preferredName : {"pipewire", "pulse", "default"}) {
        for (PaDeviceIndex index = 0; index < Pa_GetDeviceCount(); ++index) {
            const PaDeviceInfo* info = Pa_GetDeviceInfo(index);
            if (info == nullptr || info->name == nullptr || preferredName != info->name) continue;
            if ((forMicrophone ? info->maxInputChannels : info->maxOutputChannels) > 0) return index;
        }
    }
    return forMicrophone ? Pa_GetDefaultInputDevice() : Pa_GetDefaultOutputDevice();
}

PaStream* openStream(bool forMicrophone) {
    const PaDeviceIndex device = chooseDevice(forMicrophone);
    if (device == paNoDevice) throw std::runtime_error(forMicrophone ? "No microphone found" : "No speaker found");
    const PaDeviceInfo* deviceInfo = Pa_GetDeviceInfo(device);
    if (deviceInfo == nullptr) throw std::runtime_error("The sound device disappeared while opening it");
    PaStreamParameters parameters{};
    parameters.device = device;
    parameters.channelCount = 1;
    parameters.sampleFormat = paFloat32;
    parameters.suggestedLatency = forMicrophone ? deviceInfo->defaultLowInputLatency : deviceInfo->defaultLowOutputLatency;
    PaStream* stream = nullptr;
    throwOnPortAudioError(Pa_OpenStream(&stream, forMicrophone ? &parameters : nullptr, forMicrophone ? nullptr : &parameters,
                                        audioSampleRate, samplesPerVoiceFrame, paClipOff, nullptr, nullptr),
                          forMicrophone ? "Cannot open microphone" : "Cannot open speaker");
    logInfo("{} opened: {}", forMicrophone ? "Microphone" : "Speaker", deviceInfo->name);
    return stream;
}

}  // namespace

AudioDevice::AudioDevice() {
    throwOnPortAudioError(Pa_Initialize(), "Cannot start audio system");
    try {
        inputStream = openStream(true);
        outputStream = openStream(false);
        throwOnPortAudioError(Pa_StartStream(static_cast<PaStream*>(inputStream)), "Cannot start microphone");
        throwOnPortAudioError(Pa_StartStream(static_cast<PaStream*>(outputStream)), "Cannot start speaker");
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
    // Abort (not stop) so closing never waits for buffered audio to drain on a stuck device.
    for (void* stream : {inputStream, outputStream}) {
        if (stream == nullptr) continue;
        Pa_AbortStream(static_cast<PaStream*>(stream));
        Pa_CloseStream(static_cast<PaStream*>(stream));
    }
    inputStream = outputStream = nullptr;
    Pa_Terminate();
}

AudioDevice::~AudioDevice() {
    closeStreams();
    if (microphoneOverflowCount + speakerUnderflowCount > 0) {
        logDebug("Audio glitches during call: {} microphone overflows, {} speaker underflows", microphoneOverflowCount,
                 speakerUnderflowCount);
    }
}

bool AudioDevice::readMicrophoneFrame(VoiceFrame& frameOut) {
    const PaError error = Pa_ReadStream(static_cast<PaStream*>(inputStream), frameOut.data(), samplesPerVoiceFrame);
    if (error == paInputOverflowed) ++microphoneOverflowCount;  // data still valid, a little was lost before it
    if (error == paNoError || error == paInputOverflowed) return true;
    logError("Microphone read failed: {}", Pa_GetErrorText(error));
    frameOut.fill(0.0f);
    return false;
}

bool AudioDevice::writeSpeakerFrame(const VoiceFrame& frame) {
    const PaError error = Pa_WriteStream(static_cast<PaStream*>(outputStream), frame.data(), samplesPerVoiceFrame);
    if (error == paOutputUnderflowed) ++speakerUnderflowCount;
    if (error == paNoError || error == paOutputUnderflowed) return true;
    logError("Speaker write failed: {}", Pa_GetErrorText(error));
    return false;
}
