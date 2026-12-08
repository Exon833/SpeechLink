// SpeechLink - encrypted audio packets. SPDX-License-Identifier: GPL-3.0-or-later
//
// Wire format of every packet after the handshake (all the same size, so an observer
// cannot tell speech, silence, mute, keepalive or hang-up apart; video has its own fixed size):
//
//   [1 byte type = 0x10][8 byte counter, big endian][ciphertext of 96 bytes][16 byte tag]
//
// - Cipher: ChaCha20-Poly1305 (IETF), 256-bit key, one key per direction.
// - Nonce: the packet counter, so a nonce is never reused under one key.
// - Header bytes are authenticated as associated data.
// - Forward secrecy inside a call: every 65536 packets (about 22 minutes) the key is
//   replaced by a one-way hash of itself and the old key is wiped.
// - Replays and packets more than 64 behind the newest one are rejected.
#pragma once

#include "Functions/SecureMemory.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace PacketType {
constexpr std::uint8_t ClientHello = 0x01;
constexpr std::uint8_t ServerHello = 0x02;
constexpr std::uint8_t ClientConfirm = 0x03;
constexpr std::uint8_t CookieReply = 0x04;
constexpr std::uint8_t EncryptedData = 0x10;
constexpr std::uint8_t EncryptedVideo = 0x11;
}  // namespace PacketType

constexpr std::size_t channelKeyBytes = 32;
constexpr std::size_t channelPlaintextBytes = 96;
constexpr std::size_t channelHeaderBytes = 1 + 8;
constexpr std::size_t channelTagBytes = 16;
constexpr std::size_t channelPacketBytes = channelHeaderBytes + channelPlaintextBytes + channelTagBytes;
constexpr std::uint64_t packetsPerKeyEpoch = 1ULL << 16;
constexpr std::uint64_t previousKeyGracePackets = 256;  // ~5 s of late packets, then the old key is wiped

using ChannelPlaintext = std::array<unsigned char, channelPlaintextBytes>;
using ChannelPacket = std::array<unsigned char, channelPacketBytes>;

// Video uses a second fixed size (1024 bytes inside, 1049 on the wire: below the 1232-byte safe UDP size).
constexpr std::size_t videoPlaintextBytes = 1024;
constexpr std::size_t videoPacketBytes = channelHeaderBytes + videoPlaintextBytes + channelTagBytes;
using VideoPlaintext = std::array<unsigned char, videoPlaintextBytes>;
using VideoPacket = std::array<unsigned char, videoPacketBytes>;

class SecureChannel {
public:
    // Both keys must be channelKeyBytes long. The channel takes ownership and wipes them.
    SecureChannel(SecureBuffer sendingKey, SecureBuffer receivingKey);

    // Encrypts one fixed-size plaintext. Returns false only if the counter is exhausted.
    bool sealPacket(const ChannelPlaintext& plaintext, ChannelPacket& packetOut);

    // Returns true only for an authentic, never-before-seen packet; plaintextOut is
    // written only then. Any other input, of any length, is rejected without side effects.
    bool openPacket(std::span<const unsigned char> packet, ChannelPlaintext& plaintextOut);
    // The same for video packets (type 0x11), with the same counter, ratchet and replay window.
    bool sealVideoPacket(const VideoPlaintext& plaintext, VideoPacket& packetOut);
    bool openVideoPacket(std::span<const unsigned char> packet, VideoPlaintext& plaintextOut);

    // Test hook: lets the self-test jump the sending counter close to an epoch boundary.
    void setSendingCounterForTest(std::uint64_t counter);

private:
    bool sealBytes(std::uint8_t packetType, std::span<const unsigned char> plaintext, std::span<unsigned char> packetOut);
    bool openBytes(std::span<const unsigned char> packet, std::uint8_t expectedType, std::span<unsigned char> plaintextOut);
    SecureBuffer sendingKey;
    std::uint64_t sendingCounter = 0;
    std::uint64_t sendingEpoch = 0;

    SecureBuffer receivingKey;
    SecureBuffer previousReceivingKey;  // for late packets from the previous epoch
    std::uint64_t receivingEpoch = 0;
    bool anyPacketReceived = false;
    std::uint64_t highestReceivedCounter = 0;
    std::uint64_t receivedWindowBitmap = 0;  // bit i set = counter (highest - i) already seen
};

// Exposed for the self-test: one step of the one-way key ratchet.
SecureBuffer deriveNextEpochKey(const SecureBuffer& currentKey);
