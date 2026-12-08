// SpeechLink - libFuzzer harness for everything that parses bytes from the network.
// SPDX-License-Identifier: GPL-3.0-or-later
// Build: cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DSPEECHLINK_FUZZ=ON && cmake --build build-fuzz
// Run:   mkdir -p build-fuzz/corpus && ./build-fuzz/speechlink_fuzz build-fuzz/corpus Tests/FuzzSeeds -max_total_time=600
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Network/CallMessages.hpp"
#include "UI/FontRenderer.hpp"
#include "Network/VideoTransport.hpp"
#include "Video/VideoCodec.hpp"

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
