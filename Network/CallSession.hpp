// SpeechLink - one call: the host with up to 15 participants, or a participant connected to a host.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Group calls work like this: every participant has its own password handshake and its own
// encrypted link to the host. The host decrypts everyone, mixes, and sends each participant
// an encrypted mix of everybody except themselves. The host is a participant who knows the
// password, so mixing there adds no new trust, and each participant only sends one stream.
//
// Defences on the host against people who do not know the password:
// - Return-address cookies: a ClientHello is only processed if it echoes a cookie the host sent to
//   that exact address in the last minute. Faked source addresses therefore cost the host nothing.
// - Expensive handshakes (Argon2id, 256 MiB) run on their own thread, so joins never stall audio.
// - Malformed join requests are dropped by a cheap check before any expensive work or counting.
// - A failed join is counted the moment the host answers (and credited back on success). Each address
//   (IPv6: each /64 network) is slowed down exponentially after 3 failures, up to 5 minutes; failures
//   fade by one per 10 minutes. At most 100 failed joins per hour are allowed in total, which bounds
//   online password guessing to 100 guesses an hour. Trade-off: someone with many addresses can use up
//   that budget and pause new joins; the host's window then says so, and restarting hosting resets it.
// - Handshake CPU is capped (token bucket, 4 per second); at most 8 joins in progress and 16 people.
// - Each call to processIncomingPackets handles at most 64 packets, so floods cannot starve the loop.
#pragma once

#include "Audio/VoiceCodec.hpp"
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Network/UdpSocket.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

constexpr std::size_t maximumCallParticipants = 16;  // including the host
constexpr std::size_t maximumJoinsInProgress = 8;
constexpr std::chrono::seconds peerSilenceTimeout{8};
constexpr std::chrono::seconds pendingHandshakeTimeout{10};
constexpr std::chrono::seconds joinHandshakeTimeout{20};

namespace VoiceMessageKind {
constexpr unsigned char Audio = 1;
constexpr unsigned char HangUp = 2;
}  // namespace VoiceMessageKind

using EncodedVoiceFrame = std::array<unsigned char, encodedVoiceFrameBytes>;

struct ConnectedPeer {
    std::string label;      // "Host" or "Participant 3 (192.0.2.7:40000)"
    std::string checkCode;  // short authentication string to compare by voice
    PeerAddress address;
    std::unique_ptr<SecureChannel> channel;
    std::chrono::steady_clock::time_point lastAuthenticPacketTime;
    bool hungUp = false;
    // Jitter buffer, filled by the network thread and drained by the audio thread.
    std::deque<EncodedVoiceFrame> receivedFrames;
    bool playbackStarted = false;
    int consecutiveMissingFrames = 0;
    unsigned decodeFailureCount = 0;
    VoiceDecoder decoder;
    VoiceEncoder encoder;
    float level = 0.0f;
};

struct ParticipantInfo {
    std::string label;
    std::string checkCode;
    float level = 0.0f;
};

class CallSession {
public:
    // Return nullptr and fill errorMessage on failure. The password must already be validated.
    static std::unique_ptr<CallSession> startHosting(std::uint16_t port, SecureBuffer password, std::string& errorMessage);
    static std::unique_ptr<CallSession> startJoining(const std::string& hostName, std::uint16_t port,
                                                     SecureBuffer password, std::string& errorMessage);
    ~CallSession();

    bool isHost() const { return hosting; }
    // Joining only: blocks until connected (returns empty string) or failed (returns the reason).
    std::string performJoinHandshake(const std::atomic<bool>& stopRequested);
    // Network thread: waits up to timeoutMilliseconds for packets, handles them, drops silent peers.
    void processIncomingPackets(int timeoutMilliseconds);
    // With peersMutex held: encrypts one fixed-size voice message for one peer.
    bool sealVoiceMessage(ConnectedPeer& peer, unsigned char kind, std::span<const unsigned char> encodedFrame,
                          ChannelPacket& packetOut);
    void sendPacket(std::span<const unsigned char> packet, const PeerAddress& destination) {
        socket.sendTo(packet, destination);
    }
    void sendVoiceMessage(ConnectedPeer& peer, unsigned char kind, std::span<const unsigned char> encodedFrame);  // seal + send
    void sendHangUpToEveryone();

    // Empty while the call is running; the reason once it has ended (joining side only).
    std::string endReason();
    std::vector<ParticipantInfo> participantList();
    int failedJoinAttemptCount() const { return failedJoinsLastHour; }
    // True when 100 joins failed in the last hour: new joins are refused until older failures age out.
    bool joinsArePaused() const { return joinsPausedByFailures; }

    std::mutex peersMutex;
    std::vector<std::unique_ptr<ConnectedPeer>> peers;  // guarded by peersMutex

private:
    using Clock = std::chrono::steady_clock;
    using Hash = std::array<unsigned char, 32>;

    struct PendingHandshake {  // answered, waiting for the ClientConfirm
        PeerAddress address;
        Hash clientHelloHash{};
        std::vector<unsigned char> serverHello;  // re-sent unchanged if the ClientHello is repeated
        std::array<unsigned char, clientConfirmBytes> expectedClientConfirm{};
        std::string checkCode;
        std::unique_ptr<SecureChannel> channel;
        Clock::time_point startTime;
        Clock::time_point lastSendTime;
    };
    struct HandshakeJob {
        PeerAddress address;
        std::vector<unsigned char> clientHello;
    };
    struct HandshakeOutcome {
        PeerAddress address;
        Hash clientHelloHash{};
        std::optional<ServerHandshakeResult> result;
    };
    struct AddressRecord {  // join history of one IPv4 address or IPv6 /64 network
        int failures = 0;
        Clock::time_point nextAllowedTime{};
        Clock::time_point lastSeen{};
    };

    CallSession(UdpSocket socketIn, bool hostingIn, SecureBuffer passwordIn);
    void handleHostPacket(std::span<const unsigned char> packet, const PeerAddress& sender);
    void handleNewClientHello(std::span<const unsigned char> packet, const PeerAddress& sender);
    std::array<unsigned char, cookieBytes> cookieFor(const PeerAddress& address, std::uint64_t timeSlot) const;
    bool hasValidCookie(std::span<const unsigned char> clientHello, const PeerAddress& sender) const;
    std::optional<std::string> refusalReason(const PeerAddress& sender);  // nothing = may join
    void runHandshakeWorker();
    void collectFinishedHandshakes();
    void promotePendingToPeer(std::size_t pendingIndex, const ChannelPlaintext* firstMessage);
    bool acceptEncryptedPacket(ConnectedPeer& peer, std::span<const unsigned char> packet);  // peersMutex held
    void handleDecryptedMessage(ConnectedPeer& peer, const ChannelPlaintext& plaintext);    // peersMutex held
    void expireOldPendingHandshakes();
    void removeSilentOrHungUpPeers();
    void endCall(const std::string& reason);
    void logRefusal(const PeerAddress& sender, const std::string& reason);

    UdpSocket socket;
    const bool hosting;
    SecureBuffer password;  // host: read only by the handshake thread
    PeerAddress hostAddress;  // joining side only

    // Network thread only:
    std::vector<PendingHandshake> pendingHandshakes;
    std::vector<PeerAddress> addressesBeingAnswered;  // handshake thread is working on these
    std::map<std::string, AddressRecord> addressRecords;
    std::deque<Clock::time_point> failureTimesLastHour;  // includes joins still in progress
    int nextParticipantNumber = 1;
    double handshakeTokens = 8.0;
    Clock::time_point lastTokenRefill = Clock::now();
    Clock::time_point lastRefusalLogTime{};
    int unloggedRefusalCount = 0;
    SecureBuffer cookieSecret;
    std::atomic<int> failedJoinsLastHour = 0;
    std::atomic<bool> joinsPausedByFailures = false;

    std::mutex endReasonMutex;
    std::string endReasonText;

    // Handshake thread (host only).
    std::mutex handshakeMutex;
    std::condition_variable handshakeWakeUp;
    std::deque<HandshakeJob> handshakeJobs;          // guarded by handshakeMutex
    std::deque<HandshakeOutcome> handshakeOutcomes;  // guarded by handshakeMutex
    bool stopHandshakeThread = false;                // guarded by handshakeMutex
    std::thread handshakeThread;
};
