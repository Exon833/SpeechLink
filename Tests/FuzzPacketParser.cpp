// SpeechLink - libFuzzer harness for everything that parses bytes from the network.
// SPDX-License-Identifier: GPL-3.0-or-later
// Build: cmake -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DSPEECHLINK_FUZZ=ON && cmake --build build-fuzz
// Run:   mkdir -p build-fuzz/corpus && ./build-fuzz/speechlink_fuzz build-fuzz/corpus Tests/FuzzSeeds -max_total_time=600
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Network/CallMessages.hpp"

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
