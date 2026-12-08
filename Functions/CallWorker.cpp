// SpeechLink - runs a call in the background. SPDX-License-Identifier: GPL-3.0-or-later
#include "Functions/CallWorker.hpp"

#include "Audio/AudioDevice.hpp"
#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <exception>

namespace {

constexpr std::size_t framesBufferedBeforePlayback = 2;  // 40 ms head start against network jitter
constexpr int maximumConcealedFrames = 5;                 // after 100 ms of nothing, play silence instead of guessing
constexpr auto microphoneListingInterval = std::chrono::seconds(15);

// Takes the next frame of one incoming stream (peersMutex held). Returns false while the stream is
// not playing (not started yet, or silent for too long), so the caller can fall back to another stream.
bool pullStreamFrame(IncomingVoiceStream& stream, const std::string& owner, VoiceFrame& frameOut) {
    if (!stream.playbackStarted) {
        if (stream.receivedFrames.size() < framesBufferedBeforePlayback) {
            frameOut.fill(0.0f);
            return false;
        }
        stream.playbackStarted = true;
    }
    bool decoded = true;
    if (stream.receivedFrames.empty()) {
        if (++stream.consecutiveMissingFrames > maximumConcealedFrames) {
            frameOut.fill(0.0f);
            stream.playbackStarted = false;  // buffer again before resuming
            stream.consecutiveMissingFrames = 0;
            return false;
        }
        decoded = stream.decoder.decode({}, frameOut);  // packet loss concealment
    } else {
        decoded = stream.decoder.decode(stream.receivedFrames.front(), frameOut);
        stream.receivedFrames.pop_front();
        stream.consecutiveMissingFrames = 0;
    }
    if (!decoded && stream.decodeFailureCount++ % 500 == 0) {
        logWarning("Could not decode audio from {} ({} times so far)", owner, stream.decodeFailureCount);
    }
    return true;
}

void addInto(VoiceFrame& sum, const VoiceFrame& frame) {
    for (std::size_t sample = 0; sample < sum.size(); ++sample) sum[sample] += frame[sample];
}

void clampToFullScale(VoiceFrame& frame) {
    for (float& sample : frame) sample = std::clamp(sample, -1.0f, 1.0f);
}

bool sameMicrophones(const std::vector<MicrophoneSource>& left, const std::vector<MicrophoneSource>& right) {
    return std::equal(left.begin(), left.end(), right.begin(), right.end(), [](const auto& a, const auto& b) {
        return a.internalName == b.internalName && a.description == b.description;
    });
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

void CallWorker::startHosting(std::uint16_t port, SecureBuffer password, const std::string& name) {
    setStatus(CallPhase::Connecting, "Starting...");
    launch(true, {}, port, std::move(password), name);
}

void CallWorker::startJoining(const std::string& hostName, std::uint16_t port, SecureBuffer password, const std::string& name) {
    setStatus(CallPhase::Connecting, std::format("Contacting {}...", hostName));
    launch(false, hostName, port, std::move(password), name);
}

void CallWorker::launch(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password,
                        const std::string& name) {
    // The previous call has already reached Idle (the window only starts calls then), so this join is immediate.
    if (sessionThread.joinable()) sessionThread.join();
    {
        std::lock_guard lock(sharingMutex);
        localName = name;
        pendingChoices.clear();
    }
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

void CallWorker::chooseMicrophone(std::uint8_t ownerParticipantId, std::uint8_t deviceIndex) {
    std::lock_guard lock(sharingMutex);
    pendingChoices.emplace_back(ownerParticipantId, deviceIndex);
}

void CallWorker::setMicrophoneSourcesForTest(std::vector<MicrophoneSource> sources) {
    std::lock_guard lock(sharingMutex);
    sharedMicrophones = std::move(sources);
    ++sharedMicrophonesVersion;
    microphoneSourcesFixedForTest = true;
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
    if (phase != CallPhase::InCall) {
        status.participants.clear();
        status.microphonesOthersHear.clear();
        status.ownCameraPreview.reset();
        status.watchedCamera.reset();
        status.cameraMessage.clear();
        status.myCameraWatchers = 0;
    }
    if (phase == CallPhase::Idle) {
        status.failedJoinAttempts = 0;
        status.joinsPaused = false;
    }
}

void CallWorker::runSession(bool hosting, std::string hostName, std::uint16_t port, SecureBuffer password) {
    std::unique_ptr<CallSession> session;
    std::thread audioThread;
    std::thread videoThread;
    std::string endMessage;
    try {
        endMessage = runCall(hosting, hostName, port, std::move(password), session, audioThread, videoThread);
    } catch (const std::exception& error) {
        logError("The call stopped because of an internal error: {}", error.what());
        endMessage = std::format("The call stopped because of an internal error: {}", error.what());
    }
    stopRequested = true;  // also stops the audio and video threads when the call ended by itself
    if (audioThread.joinable()) audioThread.join();
    if (videoThread.joinable()) videoThread.join();
    if (session) session->sendHangUpToEveryone();
    session.reset();  // stops the handshake thread and closes the socket
    if (pendingMicrophoneListing.valid()) pendingMicrophoneListing.wait();
    pendingMicrophoneListing = {};
    microphoneLevel = 0.0f;
    logInfo("{}", endMessage);
    setStatus(CallPhase::Idle, endMessage);
    sessionFinished = true;
}

std::string CallWorker::runCall(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password,
                                std::unique_ptr<CallSession>& session, std::thread& audioThread, std::thread& videoThread) {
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
    synchronizeSharing(*session);
    appliedCameraSettings = CameraSettings{};  // a new call starts with the camera off on its side
    synchronizeCamera(*session);
    // Set before the audio thread starts, so an audio error message from it is not overwritten.
    setStatus(CallPhase::InCall, hosting ? std::format("Hosting on port {}. Waiting for people to join.", port)
                                         : "Connected. Compare the check code with the host by voice.");
    audioThread = std::thread(&CallWorker::runAudioLoop, this, std::ref(*session));
    videoThread = std::thread(&CallWorker::runVideoLoop, this, std::ref(*session));
    while (!stopRequested) {
        session->processIncomingPackets(20);
        if (std::string reason = session->endReason(); !reason.empty()) return reason;
        synchronizeSharing(*session);
        synchronizeCamera(*session);
        // Gathered before statusMutex, so the two locks are never held together.
        std::vector<ParticipantInfo> participants = session->participantList();
        const std::uint8_t wanted = session->microphonesWantedFromMe();
        std::vector<std::string> heardMicrophones;
        {
            std::lock_guard lock(sharingMutex);
            for (std::size_t index = 0; index < sharedMicrophones.size(); ++index) {
                if (wanted & (1u << index)) heardMicrophones.push_back(sharedMicrophones[index].description);
            }
        }
        std::lock_guard lock(statusMutex);
        status.participants = std::move(participants);
        status.microphonesOthersHear = std::move(heardMicrophones);
        status.failedJoinAttempts = session->failedJoinAttemptCount();
        status.joinsPaused = session->joinsArePaused();
        status.knownVideoKeys = session->knownStreamKeyCount();
    }
    return "Call ended.";
}

// Session thread: keeps the call's name, consent and microphone list in step with the window.
void CallWorker::synchronizeSharing(CallSession& session) {
    const bool allowed = allowMicrophoneChoice;
    const auto now = std::chrono::steady_clock::now();
    bool fixedForTest = false;
    {
        std::lock_guard lock(sharingMutex);
        fixedForTest = microphoneSourcesFixedForTest;
    }
    if (pendingMicrophoneListing.valid() &&
        pendingMicrophoneListing.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
        std::vector<MicrophoneSource> listed = pendingMicrophoneListing.get();
        std::lock_guard lock(sharingMutex);
        if (!microphoneSourcesFixedForTest && !sameMicrophones(listed, sharedMicrophones)) {
            sharedMicrophones = std::move(listed);
            ++sharedMicrophonesVersion;  // listeners' old choices no longer apply
        }
    }
    // The list is only gathered while sharing is allowed, and refreshed every 15 s for plugged-in devices.
    const bool listingDue = allowed && (!listedWhileAllowed || now - lastMicrophoneListing >= microphoneListingInterval);
    if (listingDue && !fixedForTest && !pendingMicrophoneListing.valid()) {
        pendingMicrophoneListing = std::async(std::launch::async, listMicrophoneSources, maximumSharedMicrophones);
        lastMicrophoneListing = now;
    }
    listedWhileAllowed = allowed;

    std::string name;
    std::vector<std::string> descriptions;
    std::uint8_t version = 0;
    std::vector<std::pair<std::uint8_t, std::uint8_t>> choices;
    {
        std::lock_guard lock(sharingMutex);
        name = localName;
        version = sharedMicrophonesVersion;
        for (const auto& source : sharedMicrophones) descriptions.push_back(source.description);
        choices.swap(pendingChoices);
    }
    session.setLocalProfile(name, allowed, version, allowed ? descriptions : std::vector<std::string>{});
    for (const auto& [ownerId, deviceIndex] : choices) session.chooseMicrophone(ownerId, deviceIndex);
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
        VoiceFrame microphone{}, mixForSpeaker{};
        std::array<std::unique_ptr<NamedMicrophoneCapture>, maximumSharedMicrophones> extraCaptures;
        std::array<std::unique_ptr<VoiceFrame>, maximumSharedMicrophones> extraFrames;  // this frame's audio, or empty
        std::array<std::unique_ptr<VoiceEncoder>, maximumSharedMicrophones> extraEncoders;
        std::vector<MicrophoneSource> capturedList;
        std::uint8_t capturedListVersion = 0;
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

            // Extra microphones: recorded only while someone chose them and sharing is allowed.
            {
                std::lock_guard lock(sharingMutex);
                if (capturedListVersion != sharedMicrophonesVersion) {
                    extraCaptures = {};  // the list changed: indexes may now mean other devices
                    capturedList = sharedMicrophones;
                    capturedListVersion = sharedMicrophonesVersion;
                }
            }
            // Indexes only mean something for one list version: record nothing until the call agrees on it.
            const auto [wantedBitmap, wantedListVersion] = session.microphonesWantedFromMeWithListVersion();
            const std::uint8_t wanted = (allowMicrophoneChoice && wantedListVersion == capturedListVersion) ? wantedBitmap : 0;
            for (std::size_t index = 0; index < maximumSharedMicrophones; ++index) {
                const bool needed = (wanted & (1u << index)) && index < capturedList.size();
                if (needed && !extraCaptures[index]) {
                    extraCaptures[index] = std::make_unique<NamedMicrophoneCapture>(capturedList[index].internalName);
                } else if (!needed && extraCaptures[index]) {
                    extraCaptures[index].reset();
                }
                VoiceFrame frame{};
                if (extraCaptures[index] && extraCaptures[index]->takeFrame(frame)) {
                    if (microphoneMuted) frame.fill(0.0f);  // mute silences every microphone
                    extraFrames[index] = std::make_unique<VoiceFrame>(frame);
                } else {
                    extraFrames[index].reset();
                }
            }
            mixAndSendOneFrame(session, microphone, extraFrames, extraEncoders, mixForSpeaker);
            if (audio && !audio->writeSpeakerFrame(mixForSpeaker)) {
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

void CallWorker::mixAndSendOneFrame(CallSession& session, const VoiceFrame& microphone,
                                    const std::array<std::unique_ptr<VoiceFrame>, maximumSharedMicrophones>& extraMicrophones,
                                    std::array<std::unique_ptr<VoiceEncoder>, maximumSharedMicrophones>& extraEncoders,
                                    VoiceFrame& mixForSpeaker) {
    std::vector<std::pair<ChannelPacket, PeerAddress>> outgoingPackets;
    EncodedVoiceFrame encoded{};
    {
        std::lock_guard lock(session.peersMutex);
        const std::size_t peerCount = session.peers.size();
        // 1. Decode every incoming stream once: each person's default microphone and any chosen extra ones.
        std::vector<VoiceFrame> defaultFrames(peerCount);
        std::vector<std::array<int, maximumSharedMicrophones>> extraFrameIndex(peerCount);
        std::vector<VoiceFrame> extraFrames;
        for (std::size_t peerIndex = 0; peerIndex < peerCount; ++peerIndex) {
            ConnectedPeer& peer = *session.peers[peerIndex];
            pullStreamFrame(peer.defaultStream, peer.label, defaultFrames[peerIndex]);
            peer.level = voiceFrameLevel(defaultFrames[peerIndex]);
            extraFrameIndex[peerIndex].fill(-1);
            for (std::size_t device = 0; device < maximumSharedMicrophones; ++device) {
                auto& stream = peer.otherMicrophoneStreams[device];
                VoiceFrame frame{};
                if (stream && pullStreamFrame(*stream, peer.label, frame)) {
                    extraFrameIndex[peerIndex][device] = static_cast<int>(extraFrames.size());
                    extraFrames.push_back(frame);
                }
            }
        }
        // What a listener (nullptr = this person) hears from a peer: their chosen microphone once its
        // audio is flowing, otherwise the default one (so switching never leaves a gap).
        auto frameHeardFrom = [&](const ConnectedPeer* listener, std::size_t ownerIndex) -> const VoiceFrame& {
            const std::uint8_t choice = session.effectiveChoiceLocked(listener, session.peers[ownerIndex]->participantId);
            if (choice != defaultMicrophoneChoice && extraFrameIndex[ownerIndex][choice] >= 0) {
                return extraFrames[static_cast<std::size_t>(extraFrameIndex[ownerIndex][choice])];
            }
            return defaultFrames[ownerIndex];
        };
        auto myFrameHeardBy = [&](const ConnectedPeer* listener) -> const VoiceFrame& {
            const std::uint8_t choice = session.effectiveChoiceLocked(listener, hostParticipantId);
            if (choice != defaultMicrophoneChoice && extraMicrophones[choice]) return *extraMicrophones[choice];
            return microphone;
        };

        // 2. My speaker: everyone I am linked to (host: every joiner; joiner: the host's mix for me).
        mixForSpeaker.fill(0.0f);
        for (std::size_t ownerIndex = 0; ownerIndex < peerCount; ++ownerIndex) addInto(mixForSpeaker, frameHeardFrom(nullptr, ownerIndex));

        // 3. What I send to each peer.
        for (std::size_t listenerIndex = 0; listenerIndex < peerCount; ++listenerIndex) {
            ConnectedPeer& listener = *session.peers[listenerIndex];
            VoiceFrame personalMix{};
            if (session.isHost()) {
                // The host mixes for each joiner: the host plus everyone else, each from the microphone this joiner chose.
                personalMix = myFrameHeardBy(&listener);
                for (std::size_t ownerIndex = 0; ownerIndex < peerCount; ++ownerIndex) {
                    if (ownerIndex != listenerIndex) addInto(personalMix, frameHeardFrom(&listener, ownerIndex));
                }
            } else {
                personalMix = microphone;  // a joiner sends its default microphone, plus chosen extra ones below
                for (std::uint8_t device = 0; device < maximumSharedMicrophones; ++device) {
                    if (!extraMicrophones[device]) continue;
                    if (!extraEncoders[device]) extraEncoders[device] = std::make_unique<VoiceEncoder>();
                    ChannelPacket packet{};
                    if (extraEncoders[device]->encode(*extraMicrophones[device], encoded) &&
                        session.sealOtherMicrophoneAudioLocked(listener, device, encoded, packet)) {
                        outgoingPackets.emplace_back(packet, listener.address);
                    }
                }
            }
            clampToFullScale(personalMix);
            ChannelPacket packet{};
            if (listener.encoder.encode(personalMix, encoded) &&
                session.sealVoiceMessage(listener, VoiceMessageKind::Audio, encoded, packet)) {
                outgoingPackets.emplace_back(packet, listener.address);
            }
        }
        session.appendDueControlPacketsLocked(outgoingPackets);
    }
    for (const auto& [packet, address] : outgoingPackets) session.sendPacket(packet, address);  // outside the lock
    clampToFullScale(mixForSpeaker);
}
