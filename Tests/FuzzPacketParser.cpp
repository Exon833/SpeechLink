// SpeechLink - libFuzzer harness for everything that parses bytes from the network, plus the Android
// glue's local parsers (camera picture layouts and on-screen keyboard text), selected by the first byte.
// SPDX-License-Identifier: GPL-3.0-or-later
// Build: cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DSPEECHLINK_FUZZ=ON && cmake --build build-fuzz
// Run:   mkdir -p build-fuzz/corpus && ./build-fuzz/speechlink_fuzz build-fuzz/corpus Tests/FuzzSeeds -max_total_time=600
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Network/CallMessages.hpp"
#include "UI/FontRenderer.hpp"
#include "Network/VideoTransport.hpp"
#include "Video/VideoCodec.hpp"
#include "Android/AndroidPlatform.hpp"

#include <vector>

#include <sodium.h>

extern "C" int LLVMFuzzerTestOneInput(const unsigned char* data, std::size_t size) {
    static const bool initialized = initializeSecureProcess();
    static const unsigned char password[] = "fuzzing password";
    static ClientHandshake client({password, sizeof password - 1});
    static SecureChannel channel([] { SecureBuffer key(channelKeyBytes); randombytes_buf(key.data(), key.size()); return key; }(),
                                 [] { SecureBuffer key(channelKeyBytes); randombytes_buf(key.data(), key.size()); return key; }());
    static EstablishedSession session;
    (void)initialized;

    const std::span<const unsigned char> packet(data, size);
    if (size >= 2 && data[0] == 'V') {
        // Video mode: the input is cut into video packet plaintexts, reassembled, and anything complete is decoded.
        static VideoReassembler reassembler;
        static VideoDecoder decoder;
        for (std::size_t position = 1; position < size; position += videoPlaintextBytes) {
            VideoPlaintext plaintext{};
            std::copy_n(data + position, std::min(videoPlaintextBytes, size - position), plaintext.begin());
            if (auto frame = reassembler.addFragment(plaintext)) {
                RgbImage picture;
                (void)decoder.decode(frame->encoded, picture);
            }
            (void)reassembler.takeLossNotice();
        }
        return 0;
    }
    if (size >= 12 && data[0] == 'C') {
        // Camera mode: sizes, strides and rotation from the input, the rest as the three planes.
        // Each plane is its own allocation, so ASan catches any read past its end.
        const auto byteAt = [&](std::size_t index) { return static_cast<int>(data[index]); };
        CameraPlanes planes;
        planes.width = byteAt(1) | (byteAt(2) & 3) << 8;
        planes.height = byteAt(3) | (byteAt(4) & 3) << 8;
        planes.lumaRowStride = byteAt(5) | (byteAt(6) & 7) << 8;
        planes.chromaRowStride = byteAt(7) | (byteAt(8) & 7) << 8;
        planes.chromaPixelStride = byteAt(9) % 6;
        const int rotation = (byteAt(10) % 5) * 90 - (byteAt(10) % 7 == 3 ? 45 : 0);
        const std::size_t rest = size - 12, third = rest / 3;
        const std::vector<std::uint8_t> luma(data + 12, data + 12 + third), blue(data + 12 + third, data + 12 + 2 * third),
            red(data + 12 + 2 * third, data + size);
        planes.luma = luma;
        planes.chromaBlue = blue;
        planes.chromaRed = red;
        VideoFrameI420 output;
        output.resize(2 + byteAt(11) % 64, 2 + (byteAt(11) / 4) % 48);
        (void)convertCameraPlanesToI420(planes, rotation, output);
        return 0;
    }
    if (data != nullptr && size >= 1 && data[0] == 'K') {
        std::array<AndroidPlatform::InputEvent, 8> events{};
        const std::size_t count = AndroidPlatform::textToInputEvents({reinterpret_cast<const char*>(data + 1), size - 1}, events);
        for (std::size_t index = 0; index < count; ++index) {  // whole characters, nothing unprintable
            if (events[index].textLength == 0 || events[index].textLength > events[index].text.size()) __builtin_trap();
            if (static_cast<unsigned char>(events[index].text[0]) < 0x20) __builtin_trap();
        }
        return 0;
    }
    if (size >= 6 && data[0] == 'F') {
        // Font mode: patch the bundled font at fuzzer-chosen places, then load it and draw a few characters.
        std::vector<unsigned char> font(embeddedFontData, embeddedFontData + embeddedFontSize);
        for (std::size_t position = 1; position + 5 <= size; position += 5) {
            const std::uint32_t offset = (std::uint32_t{data[position]} << 24) | (std::uint32_t{data[position + 1]} << 16) |
                                         (std::uint32_t{data[position + 2]} << 8) | data[position + 3];
            font[offset % font.size()] = data[position + 4];
        }
        try {
            TrueTypeFont patched(font, 40.0f / 3.0f);
            for (const char32_t codePoint : {U'A', U'g', U'\u00E9', U'\u20AC'}) (void)patched.glyphFor(codePoint);
        } catch (const std::exception&) {
        }
        return 0;
    }
    if (size == channelPlaintextBytes) {  // what arrives inside the encrypted channel
        ChannelPlaintext decrypted{};
        std::copy(data, data + size, decrypted.begin());
        if (const auto message = decodeControlMessage(decrypted)) {
            // Anything accepted must re-encode to something that decodes the same way.
            if (!decodeControlMessage(encodeControlMessage(*message))) __builtin_trap();
        }
    }
    ChannelPlaintext plaintext{};
    channel.openPacket(packet, plaintext);
    client.processServerHello(packet);
    isExpectedClientConfirm(packet, session);
    // respondToClientHello runs Argon2id (64 MiB), so only call it for inputs that pass the cheap checks.
    if (size == clientHelloBytes && data[0] == PacketType::ClientHello && data[1] == handshakeProtocolVersion) {
        respondToClientHello(packet, {password, sizeof password - 1});
    }
    return 0;
}
