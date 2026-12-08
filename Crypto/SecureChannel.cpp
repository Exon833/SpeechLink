// SpeechLink - encrypted audio packets. SPDX-License-Identifier: GPL-3.0-or-later
#include "Crypto/SecureChannel.hpp"

#include <cassert>
#include <sodium.h>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::uint64_t replayWindowSize = 64;

void writeCounterBigEndian(std::uint64_t counter, unsigned char* destination) {
    for (int byteIndex = 7; byteIndex >= 0; --byteIndex) {
        destination[byteIndex] = static_cast<unsigned char>(counter & 0xFF);
        counter >>= 8;
    }
}

std::uint64_t readCounterBigEndian(const unsigned char* source) {
    std::uint64_t counter = 0;
    for (int byteIndex = 0; byteIndex < 8; ++byteIndex) counter = (counter << 8) | source[byteIndex];
    return counter;
}

// The 96-bit nonce is 4 zero bytes followed by the 64-bit counter (little endian).
std::array<unsigned char, crypto_aead_chacha20poly1305_ietf_NPUBBYTES> nonceFromCounter(std::uint64_t counter) {
    std::array<unsigned char, crypto_aead_chacha20poly1305_ietf_NPUBBYTES> nonce{};
    for (std::size_t byteIndex = 4; byteIndex < nonce.size(); ++byteIndex) {
        nonce[byteIndex] = static_cast<unsigned char>(counter & 0xFF);
        counter >>= 8;
    }
    return nonce;
}

}  // namespace

SecureBuffer deriveNextEpochKey(const SecureBuffer& currentKey) {
    assert(currentKey.size() == channelKeyBytes);
    SecureBuffer nextKey(channelKeyBytes);
    // BLAKE2b keyed hash; one-way, so a stolen later key cannot recover earlier keys.
    crypto_kdf_derive_from_key(nextKey.data(), nextKey.size(), 1, "SLRatchT", currentKey.data());
    return nextKey;
}

SecureChannel::SecureChannel(SecureBuffer sendingKeyIn, SecureBuffer receivingKeyIn)
    : sendingKey(std::move(sendingKeyIn)), receivingKey(std::move(receivingKeyIn)) {
    if (sendingKey.size() != channelKeyBytes || receivingKey.size() != channelKeyBytes) {
        throw std::invalid_argument("SecureChannel keys must be 32 bytes");
    }
}

void SecureChannel::setSendingCounterForTest(std::uint64_t counter) {
    while (sendingEpoch < counter / packetsPerKeyEpoch) {
        sendingKey = deriveNextEpochKey(sendingKey);
        ++sendingEpoch;
    }
    sendingCounter = counter;
}

bool SecureChannel::sealPacket(const ChannelPlaintext& plaintext, ChannelPacket& packetOut) {
    return sealBytes(PacketType::EncryptedData, plaintext, packetOut);
}

bool SecureChannel::sealVideoPacket(const VideoPlaintext& plaintext, VideoPacket& packetOut) {
    return sealBytes(PacketType::EncryptedVideo, plaintext, packetOut);
}

bool SecureChannel::openPacket(std::span<const unsigned char> packet, ChannelPlaintext& plaintextOut) {
    return openBytes(packet, PacketType::EncryptedData, plaintextOut);
}

bool SecureChannel::openVideoPacket(std::span<const unsigned char> packet, VideoPlaintext& plaintextOut) {
    return openBytes(packet, PacketType::EncryptedVideo, plaintextOut);
}

// Both packet sizes share one counter, key ratchet and replay window, so nonces never repeat.
bool SecureChannel::sealBytes(std::uint8_t packetType, std::span<const unsigned char> plaintext,
                              std::span<unsigned char> packetOut) {
    assert(packetOut.size() == channelHeaderBytes + plaintext.size() + channelTagBytes);
    if (sendingCounter == UINT64_MAX) return false;
    const std::uint64_t counter = sendingCounter++;
    if (counter / packetsPerKeyEpoch != sendingEpoch) {
        sendingKey = deriveNextEpochKey(sendingKey);  // old key wiped by SecureBuffer
        ++sendingEpoch;
    }
    packetOut[0] = packetType;
    writeCounterBigEndian(counter, packetOut.data() + 1);
    const auto nonce = nonceFromCounter(counter);
    unsigned long long ciphertextLength = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(packetOut.data() + channelHeaderBytes, &ciphertextLength,
        plaintext.data(), plaintext.size(), packetOut.data(), channelHeaderBytes, nullptr, nonce.data(),
        sendingKey.data());
    assert(ciphertextLength == plaintext.size() + channelTagBytes);
    return true;
}

bool SecureChannel::openBytes(std::span<const unsigned char> packet, std::uint8_t expectedType,
                              std::span<unsigned char> plaintextOut) {
    if (packet.size() != channelHeaderBytes + plaintextOut.size() + channelTagBytes || packet[0] != expectedType) return false;
    const std::uint64_t counter = readCounterBigEndian(packet.data() + 1);

    // Replay check first (cheap), but the window is only updated after authentication.
    if (anyPacketReceived && counter <= highestReceivedCounter) {
        const std::uint64_t distanceBehindNewest = highestReceivedCounter - counter;
        if (distanceBehindNewest >= replayWindowSize) return false;
        if (receivedWindowBitmap & (1ULL << distanceBehindNewest)) return false;
    }

    const std::uint64_t packetEpoch = counter / packetsPerKeyEpoch;
    SecureBuffer nextEpochKey;
    const SecureBuffer* keyToUse = nullptr;
    if (packetEpoch == receivingEpoch) {
        keyToUse = &receivingKey;
    } else if (packetEpoch + 1 == receivingEpoch && !previousReceivingKey.empty()) {
        keyToUse = &previousReceivingKey;
    } else if (packetEpoch == receivingEpoch + 1) {
        nextEpochKey = deriveNextEpochKey(receivingKey);
        keyToUse = &nextEpochKey;
    } else {
        return false;
    }

    std::vector<unsigned char> decrypted(plaintextOut.size());
    unsigned long long decryptedLength = 0;
    const auto nonce = nonceFromCounter(counter);
    if (crypto_aead_chacha20poly1305_ietf_decrypt(decrypted.data(), &decryptedLength, nullptr,
            packet.data() + channelHeaderBytes, plaintextOut.size() + channelTagBytes, packet.data(),
            channelHeaderBytes, nonce.data(), keyToUse->data()) != 0) {
        return false;
    }

    if (!nextEpochKey.empty()) {
        previousReceivingKey = std::move(receivingKey);
        receivingKey = std::move(nextEpochKey);
        ++receivingEpoch;
    } else if (!previousReceivingKey.empty() &&
               counter >= receivingEpoch * packetsPerKeyEpoch + previousKeyGracePackets) {
        previousReceivingKey = SecureBuffer();  // forward secrecy: the old key is wiped once late packets stop
    }
    if (!anyPacketReceived || counter > highestReceivedCounter) {
        const std::uint64_t shift = anyPacketReceived ? counter - highestReceivedCounter : replayWindowSize;
        receivedWindowBitmap = shift >= replayWindowSize ? 0 : receivedWindowBitmap << shift;
        receivedWindowBitmap |= 1;
        highestReceivedCounter = counter;
        anyPacketReceived = true;
    } else {
        receivedWindowBitmap |= 1ULL << (highestReceivedCounter - counter);
    }
    std::copy(decrypted.begin(), decrypted.end(), plaintextOut.begin());
    sodium_memzero(decrypted.data(), decrypted.size());
    return true;
}
