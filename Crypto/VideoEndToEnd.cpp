// SpeechLink - end-to-end encryption of camera video. SPDX-License-Identifier: GPL-3.0-or-later
#include "Crypto/VideoEndToEnd.hpp"

#include <algorithm>
#include <cstring>
#include <sodium.h>
#include <string_view>

namespace {

void putBigEndian32(std::uint8_t* destination, std::uint32_t value) {
    for (std::size_t index = 0; index < 4; ++index) destination[index] = static_cast<std::uint8_t>(value >> (24 - 8 * index));
}

// Nonce for a frame: key epoch and frame number, zero padded to 24 bytes (unique per key, see header).
std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> frameNonce(std::uint32_t keyEpoch, std::uint32_t frameNumber) {
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    putBigEndian32(nonce.data(), keyEpoch);
    putBigEndian32(nonce.data() + 4, frameNumber);
    return nonce;
}

std::array<std::uint8_t, 9> frameAssociatedData(std::uint32_t keyEpoch, std::uint32_t frameNumber, bool keyframe) {
    std::array<std::uint8_t, 9> data{};
    putBigEndian32(data.data(), keyEpoch);
    putBigEndian32(data.data() + 4, frameNumber);
    data[8] = keyframe ? 1 : 0;
    return data;
}

std::vector<std::uint8_t> wrapAssociatedData(std::uint32_t keyEpoch, const VideoPublicKey& ownerKey, const VideoPublicKey& viewerKey) {
    static constexpr std::string_view label = "SpeechLink v1 stream key, owner to viewer";
    std::array<std::uint8_t, 4> epoch{};
    putBigEndian32(epoch.data(), keyEpoch);
    std::vector<std::uint8_t> data;
    data.reserve(label.size() + epoch.size() + 2 * videoPublicKeyBytes);
    data.insert(data.end(), label.begin(), label.end());
    data.insert(data.end(), epoch.begin(), epoch.end());
    data.insert(data.end(), ownerKey.begin(), ownerKey.end());
    data.insert(data.end(), viewerKey.begin(), viewerKey.end());
    return data;
}

// Both people sort the two public keys the same way, so they derive the same pair key and code.
void hashBothKeys(crypto_generichash_state& state, const VideoPublicKey& first, const VideoPublicKey& second) {
    const bool firstIsSmaller = std::memcmp(first.data(), second.data(), videoPublicKeyBytes) < 0;
    const VideoPublicKey& low = firstIsSmaller ? first : second;
    const VideoPublicKey& high = firstIsSmaller ? second : first;
    crypto_generichash_update(&state, low.data(), low.size());
    crypto_generichash_update(&state, high.data(), high.size());
}

bool isMissing(const VideoPublicKey& key) { return std::all_of(key.begin(), key.end(), [](std::uint8_t byte) { return byte == 0; }); }

}  // namespace

VideoKeyPair generateVideoKeyPair() {
    VideoKeyPair pair;
    pair.secretKey = SecureBuffer(crypto_box_SECRETKEYBYTES);
    crypto_box_keypair(pair.publicKey.data(), pair.secretKey.data());
    return pair;
}

SecureBuffer deriveVideoPairKey(const VideoKeyPair& mine, const VideoPublicKey& theirs) {
    if (isMissing(theirs) || mine.secretKey.empty()) return {};
    SecureBuffer shared(crypto_scalarmult_BYTES);
    if (crypto_scalarmult(shared.data(), mine.secretKey.data(), theirs.data()) != 0) return {};  // rejects weak points
    SecureBuffer pairKey(videoKeyBytes);
    crypto_generichash_state state;
    static constexpr char label[] = "SpeechLink v1 video pair key";
    crypto_generichash_init(&state, nullptr, 0, pairKey.size());
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(label), sizeof label - 1);
    crypto_generichash_update(&state, shared.data(), shared.size());
    hashBothKeys(state, mine.publicKey, theirs);
    crypto_generichash_final(&state, pairKey.data(), pairKey.size());
    return pairKey;
}

std::string videoVerificationCode(const VideoPublicKey& first, const VideoPublicKey& second) {
    if (isMissing(first) || isMissing(second)) return {};
    std::array<std::uint8_t, 13> digest{};  // 100 of these 104 bits are shown
    crypto_generichash_state state;
    static constexpr char label[] = "SpeechLink v1 video code";
    crypto_generichash_init(&state, nullptr, 0, digest.size());
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(label), sizeof label - 1);
    hashBothKeys(state, first, second);
    crypto_generichash_final(&state, digest.data(), digest.size());
    static constexpr char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";  // no I, O, 0, 1
    std::string code;
    for (std::size_t character = 0; character < 20; ++character) {  // 20 x 5 bits, in groups of five
        const std::size_t bit = character * 5;
        const unsigned window = (static_cast<unsigned>(digest[bit / 8]) << 8) | digest[bit / 8 + 1];
        code.push_back(alphabet[(window >> (11 - bit % 8)) & 31]);
        if (character % 5 == 4 && character != 19) code.push_back('-');
    }
    return code;
}

std::array<std::uint8_t, wrappedStreamKeyBytes> wrapStreamKey(const SecureBuffer& pairKey, const SecureBuffer& streamKey,
                                                              std::uint32_t keyEpoch, const VideoPublicKey& ownerKey,
                                                              const VideoPublicKey& viewerKey) {
    std::array<std::uint8_t, wrappedStreamKeyBytes> wrapped{};
    randombytes_buf(wrapped.data(), 24);  // random nonce: wrapping happens rarely
    const auto associated = wrapAssociatedData(keyEpoch, ownerKey, viewerKey);
    unsigned long long length = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(wrapped.data() + 24, &length, streamKey.data(), streamKey.size(), associated.data(),
                                               associated.size(), nullptr, wrapped.data(), pairKey.data());
    return wrapped;
}

std::optional<SecureBuffer> unwrapStreamKey(const SecureBuffer& pairKey, std::span<const std::uint8_t> wrapped, std::uint32_t keyEpoch,
                                            const VideoPublicKey& ownerKey, const VideoPublicKey& viewerKey) {
    if (pairKey.size() != videoKeyBytes || wrapped.size() != wrappedStreamKeyBytes) return std::nullopt;
    const auto associated = wrapAssociatedData(keyEpoch, ownerKey, viewerKey);
    SecureBuffer streamKey(videoKeyBytes);
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(streamKey.data(), &length, nullptr, wrapped.data() + 24, wrapped.size() - 24,
                                                   associated.data(), associated.size(), wrapped.data(), pairKey.data()) != 0) {
        return std::nullopt;
    }
    return streamKey;
}

std::uint32_t protectedFrameEpoch(std::span<const std::uint8_t> protectedFrame) {
    if (protectedFrame.size() < protectedFrameHeaderBytes) return 0;
    return (std::uint32_t{protectedFrame[0]} << 24) | (std::uint32_t{protectedFrame[1]} << 16) | (std::uint32_t{protectedFrame[2]} << 8) |
           protectedFrame[3];
}

std::vector<std::uint8_t> encryptVideoFrame(const SecureBuffer& streamKey, std::uint32_t keyEpoch, std::uint32_t frameNumber,
                                            bool keyframe, std::span<const std::uint8_t> encodedFrame) {
    std::vector<std::uint8_t> output(protectedFrameHeaderBytes + encodedFrame.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    putBigEndian32(output.data(), keyEpoch);
    const auto nonce = frameNonce(keyEpoch, frameNumber);
    const auto associated = frameAssociatedData(keyEpoch, frameNumber, keyframe);
    unsigned long long length = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(output.data() + protectedFrameHeaderBytes, &length, encodedFrame.data(), encodedFrame.size(), associated.data(),
                                               associated.size(), nullptr, nonce.data(), streamKey.data());
    return output;
}

std::optional<std::vector<std::uint8_t>> decryptVideoFrame(const SecureBuffer& streamKey, std::uint32_t frameNumber, bool keyframe,
                                                           std::span<const std::uint8_t> protectedFrame) {
    if (streamKey.size() != videoKeyBytes ||
        protectedFrame.size() < protectedFrameHeaderBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        return std::nullopt;
    }
    const std::uint32_t keyEpoch = protectedFrameEpoch(protectedFrame);
    std::vector<std::uint8_t> plaintext(protectedFrame.size() - protectedFrameHeaderBytes - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    const auto nonce = frameNonce(keyEpoch, frameNumber);
    const auto associated = frameAssociatedData(keyEpoch, frameNumber, keyframe);
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext.data(), &length, nullptr, protectedFrame.data() + protectedFrameHeaderBytes,
                                                   protectedFrame.size() - protectedFrameHeaderBytes,
                                                   associated.data(), associated.size(), nonce.data(), streamKey.data()) != 0) {
        return std::nullopt;
    }
    return plaintext;
}
