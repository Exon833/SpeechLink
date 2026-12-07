// SpeechLink - Opus voice codec. SPDX-License-Identifier: GPL-3.0-or-later
#include "Audio/VoiceCodec.hpp"

#include "Functions/DebugLog.hpp"

#include <cmath>
#include <opus/opus.h>
#include <stdexcept>

namespace {

OpusEncoder* createEncoder() {
    int error = OPUS_OK;
    OpusEncoder* encoder = opus_encoder_create(audioSampleRate, 1, OPUS_APPLICATION_VOIP, &error);
    if (error != OPUS_OK || encoder == nullptr) throw std::runtime_error("Opus encoder creation failed");
    opus_encoder_ctl(encoder, OPUS_SET_BITRATE(voiceBitrate));
    opus_encoder_ctl(encoder, OPUS_SET_VBR(0));  // hard CBR: packet length never depends on speech
    opus_encoder_ctl(encoder, OPUS_SET_DTX(0));  // never skip silent frames
    opus_encoder_ctl(encoder, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(encoder, OPUS_SET_COMPLEXITY(10));
    return encoder;
}

OpusDecoder* createDecoder() {
    int error = OPUS_OK;
    OpusDecoder* decoder = opus_decoder_create(audioSampleRate, 1, &error);
    if (error != OPUS_OK || decoder == nullptr) throw std::runtime_error("Opus decoder creation failed");
    return decoder;
}

}  // namespace

VoiceEncoder::VoiceEncoder() : encoder(createEncoder(), opus_encoder_destroy) {}

bool VoiceEncoder::encode(const VoiceFrame& frame, std::span<unsigned char, encodedVoiceFrameBytes> output) {
    const opus_int32 encodedLength = opus_encode_float(encoder.get(), frame.data(), samplesPerVoiceFrame,
                                                       output.data(), static_cast<opus_int32>(output.size()));
    if (encodedLength != static_cast<opus_int32>(encodedVoiceFrameBytes)) {
        logError("Opus produced {} bytes instead of {} (error if negative)", encodedLength, encodedVoiceFrameBytes);
        return false;
    }
    return true;
}

VoiceDecoder::VoiceDecoder() : decoder(createDecoder(), opus_decoder_destroy) {}

bool VoiceDecoder::decode(std::span<const unsigned char> encodedFrame, VoiceFrame& frameOut) {
    const int decodedSamples = opus_decode_float(decoder.get(), encodedFrame.empty() ? nullptr : encodedFrame.data(),
                                                 static_cast<opus_int32>(encodedFrame.size()), frameOut.data(),
                                                 samplesPerVoiceFrame, 0);
    if (decodedSamples != samplesPerVoiceFrame) {
        frameOut.fill(0.0f);
        return false;
    }
    return true;
}

float voiceFrameLevel(const VoiceFrame& frame) {
    double sumOfSquares = 0.0;
    for (const float sample : frame) sumOfSquares += static_cast<double>(sample) * sample;
    return static_cast<float>(std::sqrt(sumOfSquares / samplesPerVoiceFrame));
}
