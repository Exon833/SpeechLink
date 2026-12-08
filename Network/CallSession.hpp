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
#include "Network/CallMessages.hpp"
#include "Network/UdpSocket.hpp"
#include "Network/VideoTransport.hpp"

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

using EncodedVoiceFrame = std::array<unsigned char, encodedVoiceFrameBytes>;

// One incoming audio stream (a person's default microphone, or another of their microphones).
// Jitter buffer filled by the network thread and drained by the audio thread.
struct IncomingVoiceStream {
    std::deque<EncodedVoiceFrame> receivedFrames;
    bool playbackStarted = false;
    int consecutiveMissingFrames = 0;
    unsigned decodeFailureCount = 0;
    VoiceDecoder decoder;
};

struct ConnectedPeer {
    std::string label;      // for the log: "Host" or "Participant 3 (192.0.2.7:40000)"
    std::string checkCode;  // short authentication string to compare by voice
    PeerAddress address;
    std::unique_ptr<SecureChannel> channel;
    std::chrono::steady_clock::time_point lastAuthenticPacketTime;
    bool hungUp = false;
    IncomingVoiceStream defaultStream;
    std::array<std::unique_ptr<IncomingVoiceStream>, maximumSharedMicrophones> otherMicrophoneStreams;  // host side
    VoiceEncoder encoder;
    float level = 0.0f;

    // Sharing (see CallSessionSharing.cpp). Host side: what this joiner told us about itself.
    std::uint8_t participantId = hostParticipantId;  // the host assigns 1..15; the host itself is 0
    JoinGeneration joinGeneration = 0;               // different for every join, even when an id is reused
    ProfileMessage profile;                          // name, consent, microphone list version and count
    std::array<std::string, maximumSharedMicrophones> deviceDescriptions;  // only kept while choice is allowed
    std::map<std::uint8_t, std::uint8_t> chosenMicrophones;  // host side: owner id -> device this joiner wants to hear
    int lastSentDemand = -1;                                // host side: last MicrophoneDemand sent to this joiner
    std::deque<ChannelPlaintext> urgentControlMessages;     // changes, sent first (bounded)
    std::deque<ChannelPlaintext> controlQueue;              // the regular full-state cycle (bounded by the roster)
    int urgentMessagesInARow = 0;                           // fairness between changes and the full cycle

    // Camera (see CallSessionVideo.cpp). Host side: this joiner's camera, who may watch it, whom it watches.
    bool cameraOn = false;
    std::vector<ParticipantReference> cameraViewers;
    ParticipantReference watching{noCameraWatched, 0};
    int lastSentVideoDemand = -1;
    std::chrono::steady_clock::time_point lastKeyframeRequestSent{};
    std::chrono::steady_clock::time_point videoRateWindowStart{};
    unsigned videoPacketsInWindow = 0;
    unsigned malformedMessageCount = 0;                     // for throttled logging
};

struct ParticipantInfo {
    std::uint8_t participantId = hostParticipantId;
    std::string name;       // chosen by that person, or "Host" / "Participant N"
    std::string detail;     // e.g. "Participant 3, 192.0.2.7:40000"
    std::string checkCode;  // only for direct links (the host sees everyone's; a joiner sees the host's)
    float level = 0.0f;
    bool levelKnown = false;  // only the host hears each person separately
    std::string videoCode;    // compare by voice: if it matches, not even the host can see video between you
    bool videoKeyChanged = false;  // their video key changed after it was first seen: treated as an attack
    bool allowsMicrophoneChoice = false;
    std::vector<std::string> microphones;  // empty unless that person allows choosing
    std::uint8_t chosenMicrophone = defaultMicrophoneChoice;  // what I chose to hear from them
    JoinGeneration joinGeneration = 0;  // with participantId: this exact person
    bool cameraAvailable = false;   // their camera is on and they allow me to watch it
    bool mayWatchMyCamera = false;  // I allow them to watch my camera
    bool watchingThem = false;      // I am watching their camera
};

// A joiner's view of another person in the call, from the host's roster messages.
struct RosterParticipant {
    JoinGeneration joinGeneration = 0;
    bool cameraAvailableToMe = false;
    ProfileMessage profile;
    std::array<std::string, maximumSharedMicrophones> deviceDescriptions;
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

    // ---- Names and microphone choices (CallSessionSharing.cpp) ----
    // This person's name, consent and microphone list (descriptions only; internal names stay local).
    void setLocalProfile(const std::string& name, bool allowsMicrophoneChoice, std::uint8_t deviceListVersion,
                         const std::vector<std::string>& deviceDescriptions);
    // Which of another person's microphones this person wants to hear (defaultMicrophoneChoice = their default).
    void chooseMicrophone(std::uint8_t ownerParticipantId, std::uint8_t deviceIndex);
    std::uint8_t microphonesWantedFromMe();  // bitmap of this person's microphones that others chose
    // The same bitmap together with the microphone list version it refers to (indexes only mean
    // something for that version; the recorder checks it before opening any device).
    std::pair<std::uint8_t, std::uint8_t> microphonesWantedFromMeWithListVersion();
    // With peersMutex held (audio thread):
    std::uint8_t microphonesWantedFromMeLocked() const;
    std::uint8_t microphonesWantedFromPeerLocked(const ConnectedPeer& owner) const;  // host
    // What a listener (nullptr = this person) currently hears from an owner, after checking consent.
    std::uint8_t effectiveChoiceLocked(const ConnectedPeer* listener, std::uint8_t ownerParticipantId) const;
    bool sealOtherMicrophoneAudioLocked(ConnectedPeer& peer, std::uint8_t deviceIndex,
                                        std::span<const unsigned char> encodedFrame, ChannelPacket& packetOut);
    // Every 5th frame, one control message per peer (fixed rate, so changes are not visible on the wire).
    void appendDueControlPacketsLocked(std::vector<std::pair<ChannelPacket, PeerAddress>>& outgoing);

    // ---- Camera (CallSessionVideo.cpp) ----
    // Turns this person's camera on or off and sets who may watch it: exact people (id + join generation),
    // so a newcomer who later gets the same id is never allowed by an old tick.
    void setLocalCamera(bool cameraOn, const std::vector<ParticipantReference>& allowedViewers);
    void watchCamera(std::uint8_t ownerParticipantId);  // noCameraWatched = stop watching
    int myCameraWatcherCount();                         // allowed people watching me; 0 = send no video
    bool takeKeyframeRequestForMe();
    void requestKeyframeForWatchedCamera();
    std::vector<std::pair<std::uint8_t, ReassembledVideoFrame>> takeReceivedVideoFrames();  // (owner id, frame)
    // End-to-end video layer (see Crypto/VideoEndToEnd.hpp): the host only ever forwards ciphertext.
    std::vector<std::uint8_t> encryptMyVideoFrame(std::span<const std::uint8_t> encodedFrame, std::uint32_t frameNumber, bool keyframe);
    std::optional<std::vector<std::uint8_t>> decryptVideoFrameFrom(std::uint8_t ownerParticipantId, const ReassembledVideoFrame& frame);
    int knownStreamKeyCount();  // self-test: how many other people's stream keys this person holds
    // With peersMutex held: seals one of my video packets for everyone allowed who is watching me.
    void sealMyVideoForViewersLocked(const VideoPlaintext& plaintext, std::vector<std::pair<VideoPacket, PeerAddress>>& outgoing);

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
    // Sharing internals, peersMutex held:
    void handleSharingMessageLocked(ConnectedPeer& peer, const ChannelPlaintext& plaintext);
    void applyPeerProfileLocked(ConnectedPeer& peer, const ProfileMessage& profile);
    bool isValidChoiceLocked(const ConnectedPeer* listener, std::uint8_t ownerId, JoinGeneration joinGeneration,
                             std::uint8_t version, std::uint8_t deviceIndex) const;
    void pushUrgentLocked(ConnectedPeer& peer, const ChannelPlaintext& message);
    // Host: tells every joiner at once about a change (a join, a leave, a new name or consent).
    void announceRosterChangeLocked(std::optional<std::uint8_t> changedParticipantId);
    RosterEndMessage rosterEndForLocked(const ConnectedPeer& recipient) const;
    void forgetChoicesOfOwnerLocked(std::uint8_t ownerId);
    void refillControlQueueLocked(ConnectedPeer& peer);
    // Camera internals, peersMutex held:
    void handleVideoPacketLocked(ConnectedPeer& sender, VideoPlaintext& plaintext);
    bool handleCameraMessageLocked(ConnectedPeer& peer, const ControlMessage& message);  // true if it was one
    bool mayWatchLocked(const ParticipantReference& viewer, std::uint8_t ownerParticipantId) const;
    int watcherCountLocked(std::uint8_t ownerParticipantId) const;
    void requestKeyframeFromOwnerLocked(std::uint8_t ownerParticipantId);
    void receiveWatchedVideoLocked(std::uint8_t ownerParticipantId, const VideoPlaintext& plaintext);
    std::optional<VideoPublicKey> videoPublicKeyOfLocked(const ParticipantReference& person) const;
    void rotateMyStreamKeyLocked();
    std::optional<StreamKeyMessage> wrappedStreamKeyForLocked(const ParticipantReference& viewer) const;
    void handleStreamKeyLocked(ConnectedPeer& peer, const StreamKeyMessage& message);
    void noteVideoPublicKeyLocked(const ParticipantReference& person, const VideoPublicKey& key);  // pins the first one
    void distributeMyStreamKeyLocked();
    std::uint8_t lowestFreeParticipantIdLocked() const;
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
    double handshakeTokens = 8.0;
    Clock::time_point lastTokenRefill = Clock::now();
    Clock::time_point lastRefusalLogTime{};
    int unloggedRefusalCount = 0;
    SecureBuffer cookieSecret;
    std::atomic<int> failedJoinsLastHour = 0;
    std::atomic<bool> joinsPausedByFailures = false;

    std::mutex endReasonMutex;
    std::string endReasonText;

    // Sharing state, guarded by peersMutex.
    ProfileMessage localProfile;
    std::array<std::string, maximumSharedMicrophones> localDeviceDescriptions;
    std::map<std::uint8_t, std::uint8_t> localChoices;  // owner id -> device this person wants to hear
    std::map<std::uint8_t, RosterParticipant> roster;   // joining side: everyone else, host included (id 0)
    std::uint8_t demandFromHost = 0;                    // joining side: bitmap the host asked for
    std::uint8_t demandFromHostVersion = 0;
    std::uint64_t audioFrameCount = 0;
    // Camera state, guarded by peersMutex.
    bool localCameraOn = false;
    std::vector<ParticipantReference> localCameraViewers;
    ParticipantReference localWatching{noCameraWatched, 0};
    std::uint8_t videoDemandFromHost = 0;  // joining side: allowed viewers watching me
    bool keyframeRequestedOfMe = false;
    std::chrono::steady_clock::time_point lastOwnKeyframeRequest{};
    VideoReassembler watchedVideoReassembler;
    std::uint8_t watchedVideoOwner = noCameraWatched;
    std::deque<std::pair<std::uint8_t, ReassembledVideoFrame>> receivedVideoFrames;
    std::vector<std::pair<VideoPacket, PeerAddress>> forwardedVideoPackets;  // filled under peersMutex, sent after it
    // End-to-end video keys, guarded by peersMutex.
    VideoKeyPair localVideoKeys = generateVideoKeyPair();
    SecureBuffer myStreamKey;
    std::uint32_t myStreamKeyEpoch = 0;  // only grows, so replayed old keys are recognised
    struct ReceivedStreamKey {
        JoinGeneration ownerGeneration = 0;
        std::uint32_t keyEpoch = 0;
        SecureBuffer key;
    };
    std::map<std::uint8_t, std::deque<ReceivedStreamKey>> receivedStreamKeys;  // newest two per owner
    std::map<std::uint8_t, std::uint32_t> highestStreamKeyEpoch;               // per owner
    std::map<std::uint8_t, std::uint32_t> lastDecryptedVideoFrame;             // per owner: frames only move forward
    std::map<std::pair<std::uint8_t, JoinGeneration>, VideoPublicKey> pinnedVideoKeys;
    std::vector<std::pair<std::uint8_t, JoinGeneration>> changedVideoKeys;     // pinned key later replaced: distrusted
    JoinGeneration nextJoinGeneration = 1;

    // Handshake thread (host only).
    std::mutex handshakeMutex;
    std::condition_variable handshakeWakeUp;
    std::deque<HandshakeJob> handshakeJobs;          // guarded by handshakeMutex
    std::deque<HandshakeOutcome> handshakeOutcomes;  // guarded by handshakeMutex
    bool stopHandshakeThread = false;                // guarded by handshakeMutex
    std::thread handshakeThread;
};
