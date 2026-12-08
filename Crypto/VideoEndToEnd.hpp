// SpeechLink - end-to-end encryption of camera video, so not even the relaying host can see it.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Everyone in a call shares the password, so the host could sit in the middle of anything that relies on
// it alone. Video therefore gets its own layer between the two people concerned:
// - Every person makes a fresh X25519 key pair for the call and publishes the public half.
// - Each owner/viewer pair derives a pair key from the two key pairs (the host has neither secret).
// - The owner encrypts every video frame with a random stream key (XChaCha20-Poly1305) and hands that key
//   only to allowed viewers, each copy locked with that pair's key. The host forwards ciphertext only.
// - When the allowed list changes the owner switches to a new stream key, so someone removed cannot read
//   anything sent afterwards: the permission is enforced by encryption, not just by the host.
// - The "video code" for a pair comes from both public keys. If a dishonest host swapped keys to sit in
//   the middle, the two people see different codes. It is 100 bits (20 characters): the host chooses both
//   fake keys, so only a collision is needed, and 2^50 key generations do not fit into a call's setup.
// - Each person's public key is pinned when first seen; a later change is treated as an attack.
// The pair layer uses X25519; the outer link to the host is post-quantum (X-Wing) as before.
#pragma once

#include "Functions/SecureMemory.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

constexpr std::size_t videoPublicKeyBytes = 32;
constexpr std::size_t videoKeyBytes = 32;
constexpr std::size_t wrappedStreamKeyBytes = 24 + videoKeyBytes + 16;  // nonce + key + tag
constexpr std::size_t protectedFrameHeaderBytes = 4;                    // the stream key's epoch
using VideoPublicKey = std::array<std::uint8_t, videoPublicKeyBytes>;

struct VideoKeyPair {
    VideoPublicKey publicKey{};
    SecureBuffer secretKey;
};
VideoKeyPair generateVideoKeyPair();

// Empty if the other public key is invalid (e.g. all zeros, not yet received).
SecureBuffer deriveVideoPairKey(const VideoKeyPair& mine, const VideoPublicKey& theirs);
// Twenty characters like "K7QM2-XA9PD-..." (100 bits), the same for both people (empty if a key is missing).
std::string videoVerificationCode(const VideoPublicKey& first, const VideoPublicKey& second);

// Locks a stream key for one viewer. The epoch and the direction (owner's key, then viewer's key) are
// bound in, so a wrap cannot be passed off under another epoch or reflected back to its sender.
std::array<std::uint8_t, wrappedStreamKeyBytes> wrapStreamKey(const SecureBuffer& pairKey, const SecureBuffer& streamKey,
                                                              std::uint32_t keyEpoch, const VideoPublicKey& ownerKey,
                                                              const VideoPublicKey& viewerKey);
std::optional<SecureBuffer> unwrapStreamKey(const SecureBuffer& pairKey, std::span<const std::uint8_t> wrapped, std::uint32_t keyEpoch,
                                            const VideoPublicKey& ownerKey, const VideoPublicKey& viewerKey);

// [key epoch, 4 bytes][ciphertext + tag]; the frame number and key-frame flag are authenticated. Nonces never
// repeat: frame numbers only grow during a call and every key change starts a new random key.
std::uint32_t protectedFrameEpoch(std::span<const std::uint8_t> protectedFrame);  // 0 if too short
std::vector<std::uint8_t> encryptVideoFrame(const SecureBuffer& streamKey, std::uint32_t keyEpoch, std::uint32_t frameNumber,
                                            bool keyframe, std::span<const std::uint8_t> encodedFrame);
std::optional<std::vector<std::uint8_t>> decryptVideoFrame(const SecureBuffer& streamKey, std::uint32_t frameNumber, bool keyframe,
                                                           std::span<const std::uint8_t> protectedFrame);
