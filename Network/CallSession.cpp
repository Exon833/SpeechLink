// SpeechLink - one call (host or participant). SPDX-License-Identifier: GPL-3.0-or-later
#include "Network/CallSession.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <cmath>
#include <sodium.h>

namespace {

constexpr double handshakeTokensPerSecond = 4.0;
constexpr double maximumHandshakeTokens = 8.0;
constexpr int failuresBeforeAddressSlowdown = 3;
constexpr double maximumAddressSlowdownSeconds = 300.0;
constexpr std::size_t maximumFailedJoinsPerHour = 100;
constexpr std::size_t maximumAddressRecords = 4096;
constexpr std::size_t maximumQueuedFramesPerPeer = 6;  // 120 ms; older audio is dropped to keep delay low
constexpr std::size_t receiveBufferBytes = 2048;
constexpr int maximumPacketsPerProcessingRound = 64;
constexpr auto minimumResendInterval = std::chrono::milliseconds(100);  // caps resends caused by forged replies
constexpr auto failureDecayInterval = std::chrono::minutes(10);         // one remembered failure fades per interval
constexpr std::chrono::seconds cookieTimeSlot{30};  // a cookie stays valid for 30 to 60 seconds

// Hash of the part of a ClientHello that identifies it (the cookie may change between resends).
std::array<unsigned char, 32> clientHelloHash(std::span<const unsigned char> clientHello) {
    std::array<unsigned char, 32> hash{};
    const auto identifyingPart = clientHello.first(clientHelloAuthenticatedBytes);
    crypto_generichash(hash.data(), hash.size(), identifyingPart.data(), identifyingPart.size(), nullptr, 0);
    return hash;
}

std::uint64_t currentCookieTimeSlot() {
    return static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch() / cookieTimeSlot);
}

}  // namespace

CallSession::CallSession(UdpSocket socketIn, bool hostingIn, SecureBuffer passwordIn)
    : socket(std::move(socketIn)), hosting(hostingIn), password(std::move(passwordIn)) {
    if (hosting) {
        cookieSecret = SecureBuffer(crypto_generichash_KEYBYTES);
        randombytes_buf(cookieSecret.data(), cookieSecret.size());
        handshakeThread = std::thread(&CallSession::runHandshakeWorker, this);
    }
}

CallSession::~CallSession() {
    {
        std::lock_guard lock(handshakeMutex);
        stopHandshakeThread = true;
    }
    handshakeWakeUp.notify_all();
    if (handshakeThread.joinable()) handshakeThread.join();
}

std::unique_ptr<CallSession> CallSession::startHosting(std::uint16_t port, SecureBuffer password, std::string& errorMessage) {
    auto socket = UdpSocket::openForHosting(port, errorMessage);
    if (!socket) return nullptr;
    return std::unique_ptr<CallSession>(new CallSession(std::move(*socket), true, std::move(password)));
}

std::unique_ptr<CallSession> CallSession::startJoining(const std::string& hostName, std::uint16_t port,
                                                       SecureBuffer password, std::string& errorMessage) {
    PeerAddress hostAddress;
    auto socket = UdpSocket::openForJoining(hostName, port, hostAddress, errorMessage);
    if (!socket) return nullptr;
    auto session = std::unique_ptr<CallSession>(new CallSession(std::move(*socket), false, std::move(password)));
    session->hostAddress = hostAddress;
    return session;
}

// ---------------- Joining side ----------------

std::string CallSession::performJoinHandshake(const std::atomic<bool>& stopRequested) {
    ClientHandshake handshake({password.data(), password.size()});  // Argon2id: about half a second
    password.wipe();  // no longer needed on the joining side
    const auto deadline = Clock::now() + joinHandshakeTimeout;
    auto nextSendTime = Clock::now();
    auto lastSendTime = Clock::time_point{};
    std::vector<std::array<unsigned char, 32>> rejectedReplyHashes;
    std::array<unsigned char, receiveBufferBytes> buffer{};
    while (!stopRequested && Clock::now() < deadline) {
        if (Clock::now() >= nextSendTime) {
            socket.sendTo(handshake.clientHello(), hostAddress);
            lastSendTime = Clock::now();
            nextSendTime = lastSendTime + std::chrono::milliseconds(500);
        }
        PeerAddress sender;
        const auto length = socket.receive(buffer, sender, 100);
        if (!length) continue;
        const auto packet = std::span<const unsigned char>(buffer).first(*length);
        if (packet.size() == cookieReplyBytes && packet[0] == PacketType::CookieReply) {
            handshake.setCookie(packet.subspan(1));
            nextSendTime = std::min(nextSendTime, lastSendTime + minimumResendInterval);  // resend soon with the cookie
            continue;
        }
        if (packet.size() != serverHelloBytes || packet[0] != PacketType::ServerHello) continue;
        auto session = handshake.processServerHello(packet);
        if (!session) {
            // The real host resends the very same reply, so the same rejected bytes twice means a real
            // password mismatch. Different rejected replies are forgeries: ignore them and keep waiting.
            std::array<unsigned char, 32> replyHash{};
            crypto_generichash(replyHash.data(), replyHash.size(), packet.data(), packet.size(), nullptr, 0);
            logWarning("Reply from {} failed the password check", hostAddress.toString());
            if (std::find(rejectedReplyHashes.begin(), rejectedReplyHashes.end(), replyHash) != rejectedReplyHashes.end()) {
                return "The host rejected the password.";
            }
            if (rejectedReplyHashes.size() < 64) rejectedReplyHashes.push_back(replyHash);
            continue;
        }
        socket.sendTo(session->clientConfirmPacket, hostAddress);
        auto hostPeer = std::make_unique<ConnectedPeer>();
        hostPeer->label = "Host";
        hostPeer->checkCode = session->shortAuthenticationString;
        hostPeer->address = hostAddress;
        hostPeer->channel = std::make_unique<SecureChannel>(std::move(session->sendingKey), std::move(session->receivingKey));
        hostPeer->lastAuthenticPacketTime = Clock::now();
        std::lock_guard lock(peersMutex);
        peers.push_back(std::move(hostPeer));
        logInfo("Connected to host {}, encrypted channel established", hostAddress.toString());
        return {};
    }
    if (stopRequested) return "Cancelled.";
    if (!rejectedReplyHashes.empty()) return "The host rejected the password (or someone interfered with the connection).";
    return "The host did not answer. Check the address, the port and the host's firewall.";
}

// ---------------- Both sides ----------------

void CallSession::processIncomingPackets(int timeoutMilliseconds) {
    std::array<unsigned char, receiveBufferBytes> buffer{};
    PeerAddress sender;
    int waitMilliseconds = timeoutMilliseconds;
    for (int handled = 0; handled < maximumPacketsPerProcessingRound; ++handled, waitMilliseconds = 0) {
        const auto length = socket.receive(buffer, sender, waitMilliseconds);
        if (!length) break;
        const auto packet = std::span<const unsigned char>(buffer).first(*length);
        if (hosting) {
            handleHostPacket(packet, sender);
        } else if (sender == hostAddress) {
            std::lock_guard lock(peersMutex);
            if (!peers.empty()) acceptEncryptedPacket(*peers.front(), packet);
        }
    }
    if (hosting) {
        collectFinishedHandshakes();
        expireOldPendingHandshakes();
    }
    removeSilentOrHungUpPeers();
}

bool CallSession::acceptEncryptedPacket(ConnectedPeer& peer, std::span<const unsigned char> packet) {
    if (!packet.empty() && packet[0] == PacketType::EncryptedVideo) {
        VideoPlaintext video{};
        if (!peer.channel->openVideoPacket(packet, video)) return false;
        peer.lastAuthenticPacketTime = Clock::now();
        handleVideoPacketLocked(peer, video);
        return true;
    }
    ChannelPlaintext plaintext{};
    if (!peer.channel->openPacket(packet, plaintext)) return false;
    handleDecryptedMessage(peer, plaintext);
    return true;
}

void CallSession::handleDecryptedMessage(ConnectedPeer& peer, const ChannelPlaintext& plaintext) {
    peer.lastAuthenticPacketTime = Clock::now();
    const unsigned char kind = plaintext[0];
    const std::size_t payloadLength = plaintext[1];
    if (kind == VoiceMessageKind::HangUp) {
        peer.hungUp = true;
    } else if (kind == VoiceMessageKind::Audio && payloadLength == encodedVoiceFrameBytes) {
        EncodedVoiceFrame frame{};
        std::copy_n(plaintext.begin() + 2, encodedVoiceFrameBytes, frame.begin());
        peer.defaultStream.receivedFrames.push_back(frame);
        while (peer.defaultStream.receivedFrames.size() > maximumQueuedFramesPerPeer) peer.defaultStream.receivedFrames.pop_front();
    } else {
        handleSharingMessageLocked(peer, plaintext);  // names, microphone lists, choices, other microphones
    }
}

bool CallSession::sealVoiceMessage(ConnectedPeer& peer, unsigned char kind, std::span<const unsigned char> encodedFrame,
                                   ChannelPacket& packetOut) {
    static_assert(encodedVoiceFrameBytes + 2 <= channelPlaintextBytes);
    ChannelPlaintext plaintext{};  // unused bytes stay zero, so every message has the same size
    plaintext[0] = kind;
    const std::size_t payloadLength = std::min(encodedFrame.size(), encodedVoiceFrameBytes);
    plaintext[1] = static_cast<unsigned char>(payloadLength);
    std::copy_n(encodedFrame.begin(), payloadLength, plaintext.begin() + 2);
    return peer.channel->sealPacket(plaintext, packetOut);
}

void CallSession::sendVoiceMessage(ConnectedPeer& peer, unsigned char kind, std::span<const unsigned char> encodedFrame) {
    ChannelPacket packet{};
    if (sealVoiceMessage(peer, kind, encodedFrame, packet)) socket.sendTo(packet, peer.address);
}

void CallSession::sendHangUpToEveryone() {
    std::lock_guard lock(peersMutex);
    for (auto& peer : peers) {
        for (int repeat = 0; repeat < 3; ++repeat) sendVoiceMessage(*peer, VoiceMessageKind::HangUp, {});  // UDP may drop one
    }
}

void CallSession::removeSilentOrHungUpPeers() {
    std::lock_guard lock(peersMutex);
    const auto now = Clock::now();
    std::vector<std::uint8_t> removedIds;
    std::erase_if(peers, [&](const std::unique_ptr<ConnectedPeer>& peer) {
        const bool silent = now - peer->lastAuthenticPacketTime > peerSilenceTimeout;
        if (!silent && !peer->hungUp) return false;
        logInfo("{} {}", peer->label, peer->hungUp ? "left the call" : "stopped responding and was removed");
        if (!hosting) endCall(peer->hungUp ? "The host ended the call." : "The connection to the host was lost.");
        removedIds.push_back(peer->participantId);
        return true;
    });
    // A later joiner may get the same id, so choices about people who left are forgotten.
    if (hosting && !removedIds.empty()) {
        for (const std::uint8_t id : removedIds) forgetChoicesOfOwnerLocked(id);
        announceRosterChangeLocked(std::nullopt);
    }
}

void CallSession::endCall(const std::string& reason) {
    std::lock_guard lock(endReasonMutex);
    if (endReasonText.empty()) endReasonText = reason;
}

std::string CallSession::endReason() {
    std::lock_guard lock(endReasonMutex);
    return endReasonText;
}

// ---------------- Hosting side ----------------

void CallSession::handleHostPacket(std::span<const unsigned char> packet, const PeerAddress& sender) {
    {
        std::vector<std::pair<VideoPacket, PeerAddress>> toForward;
        bool fromConnectedPeer = false;
        {
            std::lock_guard lock(peersMutex);
            for (auto& peer : peers) {
                if (!(peer->address == sender)) continue;
                fromConnectedPeer = true;  // a repeated ClientHello/ClientConfirm from a connected peer is ignored
                if (!packet.empty() && (packet[0] == PacketType::EncryptedData || packet[0] == PacketType::EncryptedVideo)) {
                    acceptEncryptedPacket(*peer, packet);
                }
                break;
            }
            toForward.swap(forwardedVideoPackets);
        }
        for (const auto& [videoPacket, address] : toForward) sendPacket(videoPacket, address);
        if (fromConnectedPeer) return;
    }
    for (std::size_t index = 0; index < pendingHandshakes.size(); ++index) {
        PendingHandshake& pending = pendingHandshakes[index];
        if (!(pending.address == sender)) continue;
        if (packet.size() == clientConfirmBytes &&
            sodium_memcmp(packet.data(), pending.expectedClientConfirm.data(), clientConfirmBytes) == 0) {
            promotePendingToPeer(index, nullptr);
        } else if (!packet.empty() && packet[0] == PacketType::EncryptedData) {
            // The confirm was lost, but an authentic voice packet proves the password just as well.
            ChannelPlaintext firstMessage{};
            if (pending.channel->openPacket(packet, firstMessage)) promotePendingToPeer(index, &firstMessage);
        } else if (packet.size() == clientHelloBytes && clientHelloHash(packet) == pending.clientHelloHash &&
                   Clock::now() - pending.lastSendTime >= std::chrono::milliseconds(250)) {
            socket.sendTo(pending.serverHello, sender);  // our answer was lost; resend, no new work
            pending.lastSendTime = Clock::now();
        }
        // A different ClientHello from this address is ignored until this attempt expires,
        // so someone faking the address cannot cancel a real join.
        return;
    }
    if (std::find(addressesBeingAnswered.begin(), addressesBeingAnswered.end(), sender) != addressesBeingAnswered.end()) {
        return;  // still computing the answer for this address
    }
    if (packet.size() == clientHelloBytes && packet[0] == PacketType::ClientHello) handleNewClientHello(packet, sender);
    // Anything else from an unknown address is dropped silently.
}

std::array<unsigned char, cookieBytes> CallSession::cookieFor(const PeerAddress& address, std::uint64_t timeSlot) const {
    std::array<unsigned char, cookieBytes> cookie{};
    const std::string addressBytes = address.exactKey();
    crypto_generichash_state state;
    crypto_generichash_init(&state, cookieSecret.data(), cookieSecret.size(), cookie.size());
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(addressBytes.data()), addressBytes.size());
    crypto_generichash_update(&state, reinterpret_cast<const unsigned char*>(&timeSlot), sizeof timeSlot);
    crypto_generichash_final(&state, cookie.data(), cookie.size());
    return cookie;
}

bool CallSession::hasValidCookie(std::span<const unsigned char> clientHello, const PeerAddress& sender) const {
    const auto received = clientHello.last(cookieBytes);
    const std::uint64_t slot = currentCookieTimeSlot();
    for (const std::uint64_t candidateSlot : {slot, slot - 1}) {
        const auto expected = cookieFor(sender, candidateSlot);
        if (sodium_memcmp(received.data(), expected.data(), cookieBytes) == 0) return true;
    }
    return false;
}

std::optional<std::string> CallSession::refusalReason(const PeerAddress& sender) {
    const auto now = Clock::now();
    while (!failureTimesLastHour.empty() && now - failureTimesLastHour.front() > std::chrono::hours(1)) {
        failureTimesLastHour.pop_front();
    }
    std::size_t connectedCount = 0;
    {
        std::lock_guard lock(peersMutex);
        connectedCount = peers.size();
    }
    const std::size_t joinsInProgress = pendingHandshakes.size() + addressesBeingAnswered.size();
    if (connectedCount + 1 + joinsInProgress >= maximumCallParticipants) return "the call is full";
    if (joinsInProgress >= maximumJoinsInProgress) return "too many joins at once";
    if (failureTimesLastHour.size() >= maximumFailedJoinsPerHour) return "too many failed joins in the last hour";
    if (const auto record = addressRecords.find(sender.networkKey());
        record != addressRecords.end() && now < record->second.nextAllowedTime) {
        return "this address failed too often recently";
    }
    const double elapsedSeconds = std::chrono::duration<double>(now - lastTokenRefill).count();
    handshakeTokens = std::min(maximumHandshakeTokens, handshakeTokens + elapsedSeconds * handshakeTokensPerSecond);
    lastTokenRefill = now;
    if (handshakeTokens < 1.0) return "too many joins per second";
    handshakeTokens -= 1.0;
    return std::nullopt;
}

void CallSession::handleNewClientHello(std::span<const unsigned char> packet, const PeerAddress& sender) {
    if (!hasValidCookie(packet, sender)) {
        // Cheap, stateless and smaller than the request: proves the sender really receives at this address.
        std::array<unsigned char, cookieReplyBytes> reply{};
        reply[0] = PacketType::CookieReply;
        const auto cookie = cookieFor(sender, currentCookieTimeSlot());
        std::copy(cookie.begin(), cookie.end(), reply.begin() + 1);
        socket.sendTo(reply, sender);
        return;
    }
    if (!isPlausibleClientHello(packet)) return;  // garbage costs nothing and is not counted as a guess
    if (const auto reason = refusalReason(sender)) {
        logRefusal(sender, *reason);
        return;  // the joiner retries every 500 ms
    }
    // Counted as a failure now and credited back on success, so batching guesses gains nothing.
    const auto now = Clock::now();
    if (addressRecords.size() >= maximumAddressRecords) {
        std::erase_if(addressRecords, [&](const auto& entry) { return now - entry.second.lastSeen > std::chrono::hours(1); });
    }
    AddressRecord& record = addressRecords[sender.networkKey()];
    // 3: old failures fade, so a typo long ago does not slow down a friend behind the same router forever.
    if (record.failures > 0) {
        record.failures = std::max(0, record.failures - static_cast<int>((now - record.lastSeen) / failureDecayInterval));
    }
    record.lastSeen = now;
    if (++record.failures >= failuresBeforeAddressSlowdown) {
        const double delaySeconds = std::min(maximumAddressSlowdownSeconds,
                                             std::pow(2.0, record.failures - failuresBeforeAddressSlowdown));
        record.nextAllowedTime = now + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(delaySeconds));
    }
    failureTimesLastHour.push_back(now);
    addressesBeingAnswered.push_back(sender);
    {
        std::lock_guard lock(handshakeMutex);
        handshakeJobs.push_back({sender, std::vector<unsigned char>(packet.begin(), packet.end())});
    }
    handshakeWakeUp.notify_one();
    logInfo("Join request from {} accepted for checking", sender.toString());
}

void CallSession::runHandshakeWorker() {
    while (true) {
        HandshakeJob job;
        {
            std::unique_lock lock(handshakeMutex);
            handshakeWakeUp.wait(lock, [&] { return stopHandshakeThread || !handshakeJobs.empty(); });
            if (stopHandshakeThread) return;
            job = std::move(handshakeJobs.front());
            handshakeJobs.pop_front();
        }
        HandshakeOutcome outcome{job.address, clientHelloHash(job.clientHello), std::nullopt};
        try {
            outcome.result = respondToClientHello(job.clientHello, {password.data(), password.size()});
        } catch (const std::exception& error) {
            logError("Handshake computation failed: {}", error.what());  // e.g. Argon2id out of memory
        }
        std::lock_guard lock(handshakeMutex);
        handshakeOutcomes.push_back(std::move(outcome));
    }
}

void CallSession::collectFinishedHandshakes() {
    std::deque<HandshakeOutcome> finished;
    {
        std::lock_guard lock(handshakeMutex);
        finished.swap(handshakeOutcomes);
    }
    for (HandshakeOutcome& outcome : finished) {
        std::erase(addressesBeingAnswered, outcome.address);
        if (!outcome.result) {
            logWarning("Invalid join request from {}", outcome.address.toString());
            continue;
        }
        PendingHandshake pending;
        pending.address = outcome.address;
        pending.clientHelloHash = outcome.clientHelloHash;
        pending.serverHello = std::move(outcome.result->serverHello);
        pending.expectedClientConfirm = outcome.result->session.clientConfirmPacket;
        pending.checkCode = outcome.result->session.shortAuthenticationString;
        pending.channel = std::make_unique<SecureChannel>(std::move(outcome.result->session.sendingKey),
                                                          std::move(outcome.result->session.receivingKey));
        pending.startTime = pending.lastSendTime = Clock::now();
        socket.sendTo(pending.serverHello, pending.address);
        pendingHandshakes.push_back(std::move(pending));
    }
    const int unfinished = static_cast<int>(pendingHandshakes.size() + addressesBeingAnswered.size());
    failedJoinsLastHour = std::max(0, static_cast<int>(failureTimesLastHour.size()) - unfinished);
    joinsPausedByFailures = failureTimesLastHour.size() >= maximumFailedJoinsPerHour;
}

void CallSession::promotePendingToPeer(std::size_t pendingIndex, const ChannelPlaintext* firstMessage) {
    PendingHandshake& pending = pendingHandshakes[pendingIndex];
    auto peer = std::make_unique<ConnectedPeer>();
    {
        std::lock_guard lock(peersMutex);
        peer->participantId = lowestFreeParticipantIdLocked();
        peer->joinGeneration = nextJoinGeneration++;
    }
    peer->label = std::format("Participant {} ({})", peer->participantId, pending.address.toString());
    peer->checkCode = pending.checkCode;
    peer->address = pending.address;
    peer->channel = std::move(pending.channel);
    peer->lastAuthenticPacketTime = Clock::now();
    logInfo("{} joined, check code {}", peer->label, peer->checkCode);
    // Credit back the failure that was counted when this join was answered.
    if (auto record = addressRecords.find(pending.address.networkKey()); record != addressRecords.end()) {
        record->second.failures = std::max(0, record->second.failures - 1);
        if (record->second.failures < failuresBeforeAddressSlowdown) record->second.nextAllowedTime = {};
    }
    if (!failureTimesLastHour.empty()) failureTimesLastHour.pop_back();
    pendingHandshakes.erase(pendingHandshakes.begin() + static_cast<std::ptrdiff_t>(pendingIndex));
    std::lock_guard lock(peersMutex);
    if (firstMessage != nullptr) handleDecryptedMessage(*peer, *firstMessage);
    const std::uint8_t newId = peer->participantId;
    peers.push_back(std::move(peer));
    announceRosterChangeLocked(newId);
}

void CallSession::expireOldPendingHandshakes() {
    const auto now = Clock::now();
    std::erase_if(pendingHandshakes, [&](const PendingHandshake& pending) {
        if (now - pending.startTime < pendingHandshakeTimeout) return false;
        logWarning("Join attempt from {} never completed (wrong password?)", pending.address.toString());
        return true;  // already counted as a failure when it was answered
    });
}

void CallSession::logRefusal(const PeerAddress& sender, const std::string& reason) {
    // Throttled: a flood of refused joins must not fill the disk with log lines.
    const auto now = Clock::now();
    if (now - lastRefusalLogTime < std::chrono::seconds(5)) {
        ++unloggedRefusalCount;
        return;
    }
    logWarning("Join from {} refused: {} ({} similar refusals not logged)", sender.toString(), reason, unloggedRefusalCount);
    lastRefusalLogTime = now;
    unloggedRefusalCount = 0;
}
