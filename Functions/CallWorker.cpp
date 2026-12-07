// SpeechLink - runs a call in the background. SPDX-License-Identifier: GPL-3.0-or-later
#include "Functions/CallWorker.hpp"

#include "Audio/AudioDevice.hpp"
#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <exception>

namespace {

constexpr std::size_t framesBufferedBeforePlayback = 2;  // 40 ms head start against network jitter
constexpr int maximumConcealedFrames = 5;                 // after 100 ms of nothing, play silence instead of guessing

// Takes the next frame of one peer from its jitter buffer (peersMutex held).
void pullPeerFrame(ConnectedPeer& peer, VoiceFrame& frameOut) {
    if (!peer.playbackStarted) {
        if (peer.receivedFrames.size() < framesBufferedBeforePlayback) {
            frameOut.fill(0.0f);
            peer.level = 0.0f;
            return;
        }
        peer.playbackStarted = true;
    }
    bool decoded = true;
    if (peer.receivedFrames.empty()) {
        if (++peer.consecutiveMissingFrames <= maximumConcealedFrames) {
            decoded = peer.decoder.decode({}, frameOut);  // packet loss concealment
        } else {
            frameOut.fill(0.0f);
            peer.playbackStarted = false;  // buffer again before resuming
            peer.consecutiveMissingFrames = 0;
        }
    } else {
        decoded = peer.decoder.decode(peer.receivedFrames.front(), frameOut);
        peer.receivedFrames.pop_front();
        peer.consecutiveMissingFrames = 0;
    }
    if (!decoded && peer.decodeFailureCount++ % 500 == 0) {
        logWarning("Could not decode audio from {} ({} times so far)", peer.label, peer.decodeFailureCount);
    }
    peer.level = voiceFrameLevel(frameOut);
}

void clampToFullScale(VoiceFrame& frame) {
    for (float& sample : frame) sample = std::clamp(sample, -1.0f, 1.0f);
}

}  // namespace

std::string checkPasswordRules(std::size_t passwordLength) {
    if (passwordLength < minimumPasswordLength) {
        return std::format("The password must be at least {} characters long. Several random words work well.",
                           minimumPasswordLength);
    }
    return {};
}

CallWorker::~CallWorker() {
    stopRequested = true;
    if (sessionThread.joinable()) sessionThread.join();
}

void CallWorker::startHosting(std::uint16_t port, SecureBuffer password) {
    setStatus(CallPhase::Connecting, "Starting...");
    launch(true, {}, port, std::move(password));
}

void CallWorker::startJoining(const std::string& hostName, std::uint16_t port, SecureBuffer password) {
    setStatus(CallPhase::Connecting, std::format("Contacting {}...", hostName));
    launch(false, hostName, port, std::move(password));
}

void CallWorker::launch(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password) {
    // The previous call has already reached Idle (the window only starts calls then), so this join is immediate.
    if (sessionThread.joinable()) sessionThread.join();
    stopRequested = false;
    sessionFinished = false;
    sessionThread = std::thread(&CallWorker::runSession, this, hosting, hostName, port, std::move(password));
}

void CallWorker::requestHangUp() {
    stopRequested = true;
    std::lock_guard lock(statusMutex);
    if (status.phase != CallPhase::Idle) {
        status.phase = CallPhase::Ending;
        status.message = "Ending the call...";
    }
}

bool CallWorker::waitUntilStopped(std::chrono::milliseconds timeLimit) {
    const auto deadline = std::chrono::steady_clock::now() + timeLimit;
    while (!sessionFinished) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

CallStatusSnapshot CallWorker::snapshot() {
    std::lock_guard lock(statusMutex);
    CallStatusSnapshot copy = status;
    copy.microphoneLevel = microphoneLevel;
    return copy;
}

void CallWorker::setStatus(CallPhase phase, const std::string& message) {
    std::lock_guard lock(statusMutex);
    // Once hang-up was requested, only the final Idle state may replace "Ending the call...".
    if (status.phase == CallPhase::Ending && phase != CallPhase::Idle) return;
    status.phase = phase;
    status.message = message;
    if (phase != CallPhase::InCall) status.participants.clear();
    if (phase == CallPhase::Idle) {
        status.failedJoinAttempts = 0;
        status.joinsPaused = false;
    }
}

void CallWorker::runSession(bool hosting, std::string hostName, std::uint16_t port, SecureBuffer password) {
    std::unique_ptr<CallSession> session;
    std::thread audioThread;
    std::string endMessage;
    try {
        endMessage = runCall(hosting, hostName, port, std::move(password), session, audioThread);
    } catch (const std::exception& error) {
        logError("The call stopped because of an internal error: {}", error.what());
        endMessage = std::format("The call stopped because of an internal error: {}", error.what());
    }
    stopRequested = true;  // also stops the audio thread when the call ended by itself
    if (audioThread.joinable()) audioThread.join();
    if (session) session->sendHangUpToEveryone();
    session.reset();  // stops the handshake thread and closes the socket
    microphoneLevel = 0.0f;
    logInfo("{}", endMessage);
    setStatus(CallPhase::Idle, endMessage);
    sessionFinished = true;
}

std::string CallWorker::runCall(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password,
                                std::unique_ptr<CallSession>& session, std::thread& audioThread) {
    {
        std::lock_guard lock(statusMutex);
        status.hosting = hosting;
    }
    std::string errorMessage;
    session = hosting ? CallSession::startHosting(port, std::move(password), errorMessage)
                      : CallSession::startJoining(hostName, port, std::move(password), errorMessage);
    if (!session) return errorMessage;
    if (!hosting) {
        setStatus(CallPhase::Connecting, "Checking the password with the host...");
        if (std::string failure = session->performJoinHandshake(stopRequested); !failure.empty()) return failure;
    }
    // Set before the audio thread starts, so an audio error message from it is not overwritten.
    setStatus(CallPhase::InCall, hosting ? std::format("Hosting on port {}. Waiting for people to join.", port)
                                         : "Connected. Compare the check code with the host by voice.");
    audioThread = std::thread(&CallWorker::runAudioLoop, this, std::ref(*session));
    while (!stopRequested) {
        session->processIncomingPackets(20);
        if (std::string reason = session->endReason(); !reason.empty()) return reason;
        std::vector<ParticipantInfo> participants = session->participantList();  // taken before statusMutex
        std::lock_guard lock(statusMutex);
        status.participants = std::move(participants);
        status.failedJoinAttempts = session->failedJoinAttemptCount();
        status.joinsPaused = session->joinsArePaused();
    }
    return "Call ended.";
}

void CallWorker::runAudioLoop(CallSession& session) {
    try {
        std::unique_ptr<AudioDevice> audio;
        auto reportAudioProblem = [&](const std::string& problem) {
            logError("Audio problem: {}", problem);
            setStatus(CallPhase::InCall, std::format("Audio problem: {}. The call continues without sound.", problem));
        };
        try {
            audio = std::make_unique<AudioDevice>();
        } catch (const std::exception& error) {
            reportAudioProblem(error.what());  // silent frames keep the link alive so the others do not time out
        }
        VoiceFrame microphone{}, everyoneMixed{};
        auto nextSilentTick = std::chrono::steady_clock::now();
        while (!stopRequested) {
            if (audio && !audio->readMicrophoneFrame(microphone)) {  // the read paces this loop at 20 ms
                audio.reset();
                reportAudioProblem("the microphone stopped working");
                nextSilentTick = std::chrono::steady_clock::now();
            }
            if (!audio) {
                nextSilentTick += std::chrono::milliseconds(20);
                std::this_thread::sleep_until(nextSilentTick);
                microphone.fill(0.0f);
            }
            if (microphoneMuted) microphone.fill(0.0f);
            microphoneLevel = voiceFrameLevel(microphone);
            mixAndSendOneFrame(session, microphone, everyoneMixed);
            if (audio && !audio->writeSpeakerFrame(everyoneMixed)) {
                audio.reset();
                reportAudioProblem("the speaker stopped working");
                nextSilentTick = std::chrono::steady_clock::now();
            }
        }
    } catch (const std::exception& error) {
        logError("Audio thread stopped: {}", error.what());
        stopRequested = true;  // ends the call cleanly instead of crashing the program
    }
}

void CallWorker::mixAndSendOneFrame(CallSession& session, const VoiceFrame& microphone, VoiceFrame& everyoneMixed) {
    std::vector<std::pair<ChannelPacket, PeerAddress>> outgoingPackets;
    {
        std::lock_guard lock(session.peersMutex);
        std::vector<VoiceFrame> peerFrames(session.peers.size());
        everyoneMixed.fill(0.0f);
        for (std::size_t peerIndex = 0; peerIndex < session.peers.size(); ++peerIndex) {
            pullPeerFrame(*session.peers[peerIndex], peerFrames[peerIndex]);
            for (std::size_t sample = 0; sample < everyoneMixed.size(); ++sample) everyoneMixed[sample] += peerFrames[peerIndex][sample];
        }
        // Each peer gets the microphone plus everyone else, never their own voice back.
        // With a single peer (joining side) this is just the microphone.
        VoiceFrame personalMix{};
        EncodedVoiceFrame encoded{};
        for (std::size_t peerIndex = 0; peerIndex < session.peers.size(); ++peerIndex) {
            for (std::size_t sample = 0; sample < personalMix.size(); ++sample) {
                personalMix[sample] = microphone[sample] + everyoneMixed[sample] - peerFrames[peerIndex][sample];
            }
            clampToFullScale(personalMix);
            ConnectedPeer& peer = *session.peers[peerIndex];
            ChannelPacket packet{};
            if (peer.encoder.encode(personalMix, encoded) &&
                session.sealVoiceMessage(peer, VoiceMessageKind::Audio, encoded, packet)) {
                outgoingPackets.emplace_back(packet, peer.address);
            }
        }
    }
    for (const auto& [packet, address] : outgoingPackets) session.sendPacket(packet, address);  // outside the lock
    clampToFullScale(everyoneMixed);
}
