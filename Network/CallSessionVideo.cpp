// SpeechLink - cameras inside a call. SPDX-License-Identifier: GPL-3.0-or-later
//
// How a camera reaches a viewer:
// 1. The owner turns the camera on and ticks, per person, "May see my camera". The list names exact
//    people (participant id + join generation), so a newcomer who later gets the same id is not allowed.
// 2. A viewer picks one camera to watch. The host keeps that choice, but forwards video only while the
//    owner's camera is on and the owner allows that viewer.
// 3. The host tells each owner how many allowed viewers are watching (VideoDemand). A joiner's camera
//    sends nothing while that number is 0.
// 4. Video packets go owner -> host -> each allowed watching viewer, re-encrypted per link, padding included,
//    so every link carries the owner's constant packet rate.
// The host relays the video, so like the audio it is trusted with it: anyone with the password could act
// as host. The permissions keep a camera from the other participants.
#include "Network/CallSession.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <sodium.h>
#include <utility>

namespace {

using Clock = std::chrono::steady_clock;
constexpr unsigned maximumVideoPacketsPerSecondFromPeer = 450;  // above the highest quality's rate (~390)
constexpr std::size_t maximumQueuedReceivedFrames = 8;
constexpr auto minimumKeyframeRequestInterval = std::chrono::seconds(1);

}  // namespace

// ---------------- Settings from this person (session thread) ----------------

void CallSession::setLocalCamera(bool cameraOn, const std::vector<ParticipantReference>& allowedViewers) {
    std::lock_guard lock(peersMutex);
    std::vector<ParticipantReference> viewers(allowedViewers.begin(),
                                              allowedViewers.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(allowedViewers.size(), 15)));
    if (cameraOn == localCameraOn && viewers == localCameraViewers) return;
    localCameraOn = cameraOn;
    localCameraViewers = viewers;
    rotateMyStreamKeyLocked();  // a new key on every change: someone removed cannot read what follows
    logInfo("Camera {}, {} person(s) may watch it", cameraOn ? "on" : "off", viewers.size());
    if (hosting) {
        announceRosterChangeLocked(hostParticipantId);  // "camera available to you" changes per person
    } else if (!peers.empty()) {
        // Sent twice: a lost revoke must not leave the host forwarding until the next full-state cycle.
        const auto state = encodeControlMessage(CameraStateMessage{localCameraOn, localCameraViewers});
        pushUrgentLocked(*peers.front(), state);
        pushUrgentLocked(*peers.front(), state);
    }
    distributeMyStreamKeyLocked();
}

void CallSession::watchCamera(std::uint8_t ownerParticipantId) {
    std::lock_guard lock(peersMutex);
    ParticipantReference owner{noCameraWatched, 0};
    if (ownerParticipantId != noCameraWatched) {
        if (hosting) {
            for (const auto& peer : peers) {
                if (peer->participantId == ownerParticipantId) owner = {ownerParticipantId, peer->joinGeneration};
            }
        } else if (const auto known = roster.find(ownerParticipantId); known != roster.end()) {
            owner = {ownerParticipantId, known->second.joinGeneration};
        }
    }
    if (owner == localWatching) return;
    localWatching = owner;
    watchedVideoReassembler.reset();
    watchedVideoOwner = owner.participantId;
    receivedVideoFrames.clear();
    if (hosting) {
        if (owner.participantId != noCameraWatched) requestKeyframeFromOwnerLocked(owner.participantId);
    } else if (!peers.empty()) {
        pushUrgentLocked(*peers.front(), encodeControlMessage(WatchCameraMessage{owner}));
    }
}

int CallSession::myCameraWatcherCount() {
    std::lock_guard lock(peersMutex);
    if (!localCameraOn) return 0;  // checked here as well: nothing is sent while the camera is off
    return hosting ? watcherCountLocked(hostParticipantId) : videoDemandFromHost;
}

bool CallSession::takeKeyframeRequestForMe() {
    std::lock_guard lock(peersMutex);
    return std::exchange(keyframeRequestedOfMe, false);
}

void CallSession::requestKeyframeForWatchedCamera() {
    std::lock_guard lock(peersMutex);
    if (localWatching.participantId == noCameraWatched) return;
    if (hosting) {
        requestKeyframeFromOwnerLocked(localWatching.participantId);
    } else if (!peers.empty() && Clock::now() - lastOwnKeyframeRequest >= minimumKeyframeRequestInterval) {
        lastOwnKeyframeRequest = Clock::now();
        pushUrgentLocked(*peers.front(), encodeControlMessage(KeyframeRequestMessage{}));
    }
}

std::vector<std::pair<std::uint8_t, ReassembledVideoFrame>> CallSession::takeReceivedVideoFrames() {
    std::lock_guard lock(peersMutex);
    std::vector<std::pair<std::uint8_t, ReassembledVideoFrame>> frames(std::make_move_iterator(receivedVideoFrames.begin()),
                                                                      std::make_move_iterator(receivedVideoFrames.end()));
    receivedVideoFrames.clear();
    return frames;
}

void CallSession::sealMyVideoForViewersLocked(const VideoPlaintext& plaintext,
                                              std::vector<std::pair<VideoPacket, PeerAddress>>& outgoing) {
    if (!localCameraOn) return;
    VideoPlaintext labelled = plaintext;
    if (hosting) {
        setVideoOwner(labelled, hostParticipantId);
        for (auto& viewer : peers) {
            const ParticipantReference reference{viewer->participantId, viewer->joinGeneration};
            if (!(viewer->watching == ParticipantReference{hostParticipantId, 0}) || !mayWatchLocked(reference, hostParticipantId)) continue;
            VideoPacket packet{};
            if (viewer->channel->sealVideoPacket(labelled, packet)) outgoing.emplace_back(packet, viewer->address);
        }
    } else if (!peers.empty() && videoDemandFromHost > 0) {
        VideoPacket packet{};
        if (peers.front()->channel->sealVideoPacket(labelled, packet)) outgoing.emplace_back(packet, peers.front()->address);
    }
}

// ---------------- Permission checks (peersMutex held) ----------------

bool CallSession::mayWatchLocked(const ParticipantReference& viewer, std::uint8_t ownerParticipantId) const {
    if (ownerParticipantId == hostParticipantId) {
        return localCameraOn && std::find(localCameraViewers.begin(), localCameraViewers.end(), viewer) != localCameraViewers.end();
    }
    for (const auto& owner : peers) {
        if (owner->participantId != ownerParticipantId) continue;
        return owner->cameraOn && std::find(owner->cameraViewers.begin(), owner->cameraViewers.end(), viewer) != owner->cameraViewers.end();
    }
    return false;
}

int CallSession::watcherCountLocked(std::uint8_t ownerParticipantId) const {
    if (!hosting) return 0;
    ParticipantReference owner{ownerParticipantId, 0};
    for (const auto& peer : peers) {
        if (peer->participantId == ownerParticipantId) owner.joinGeneration = peer->joinGeneration;
    }
    int count = 0;
    if (ownerParticipantId != hostParticipantId && localWatching == owner && mayWatchLocked({hostParticipantId, 0}, ownerParticipantId)) ++count;
    for (const auto& viewer : peers) {
        if (viewer->participantId == ownerParticipantId || !(viewer->watching == owner)) continue;
        if (mayWatchLocked({viewer->participantId, viewer->joinGeneration}, ownerParticipantId)) ++count;
    }
    return count;
}

void CallSession::requestKeyframeFromOwnerLocked(std::uint8_t ownerParticipantId) {
    if (ownerParticipantId == hostParticipantId) {
        keyframeRequestedOfMe = true;
        return;
    }
    for (auto& owner : peers) {
        if (owner->participantId != ownerParticipantId) continue;
        if (Clock::now() - owner->lastKeyframeRequestSent < minimumKeyframeRequestInterval) return;
        owner->lastKeyframeRequestSent = Clock::now();
        pushUrgentLocked(*owner, encodeControlMessage(KeyframeRequestMessage{}));
    }
}

// ---------------- Incoming (network thread, peersMutex held) ----------------

bool CallSession::handleCameraMessageLocked(ConnectedPeer& peer, const ControlMessage& message) {
    if (hosting) {
        if (const auto* state = std::get_if<CameraStateMessage>(&message)) {
            if (state->cameraOn != peer.cameraOn || state->allowedViewers != peer.cameraViewers) {
                peer.cameraOn = state->cameraOn;
                peer.cameraViewers = state->allowedViewers;  // kept while off; being off already blocks watching
                announceRosterChangeLocked(peer.participantId);
            }
            return true;
        }
        if (const auto* watch = std::get_if<WatchCameraMessage>(&message)) {
            if (!(watch->owner == peer.watching)) {
                peer.watching = watch->owner.participantId == peer.participantId ? ParticipantReference{noCameraWatched, 0} : watch->owner;
                const ParticipantReference viewer{peer.participantId, peer.joinGeneration};
                if (peer.watching.participantId != noCameraWatched && mayWatchLocked(viewer, peer.watching.participantId)) {
                    requestKeyframeFromOwnerLocked(peer.watching.participantId);
                }
            }
            return true;
        }
        if (const auto* key = std::get_if<StreamKeyMessage>(&message)) {
            handleStreamKeyLocked(peer, *key);
            return true;
        }
        if (std::holds_alternative<KeyframeRequestMessage>(message)) {
            const ParticipantReference viewer{peer.participantId, peer.joinGeneration};
            if (peer.watching.participantId != noCameraWatched && mayWatchLocked(viewer, peer.watching.participantId)) {
                requestKeyframeFromOwnerLocked(peer.watching.participantId);
            }
            return true;
        }
        return std::holds_alternative<VideoDemandMessage>(message);  // only the host sends these: ignore
    }
    if (const auto* demand = std::get_if<VideoDemandMessage>(&message)) {
        videoDemandFromHost = demand->watcherCount;
        return true;
    }
    if (const auto* key = std::get_if<StreamKeyMessage>(&message)) {
        handleStreamKeyLocked(peer, *key);
        return true;
    }
    if (std::holds_alternative<KeyframeRequestMessage>(message)) {
        keyframeRequestedOfMe = true;
        return true;
    }
    return std::holds_alternative<CameraStateMessage>(message) || std::holds_alternative<WatchCameraMessage>(message);
}

void CallSession::receiveWatchedVideoLocked(std::uint8_t ownerParticipantId, const VideoPlaintext& plaintext) {
    if (watchedVideoOwner != ownerParticipantId) {
        watchedVideoReassembler.reset();
        watchedVideoOwner = ownerParticipantId;
    }
    if (auto frame = watchedVideoReassembler.addFragment(plaintext)) {
        receivedVideoFrames.emplace_back(ownerParticipantId, std::move(*frame));
        while (receivedVideoFrames.size() > maximumQueuedReceivedFrames) receivedVideoFrames.pop_front();
    }
    if (watchedVideoReassembler.takeLossNotice()) {
        if (hosting) {
            requestKeyframeFromOwnerLocked(ownerParticipantId);
        } else if (!peers.empty() && Clock::now() - lastOwnKeyframeRequest >= minimumKeyframeRequestInterval) {
            lastOwnKeyframeRequest = Clock::now();
            pushUrgentLocked(*peers.front(), encodeControlMessage(KeyframeRequestMessage{}));
        }
    }
}

void CallSession::handleVideoPacketLocked(ConnectedPeer& sender, VideoPlaintext& plaintext) {
    if (!hosting) {
        // From the host: only the camera this person chose to watch is used.
        const std::uint8_t owner = videoOwnerOf(plaintext);
        if (localWatching.participantId != noCameraWatched && owner == localWatching.participantId) {
            receiveWatchedVideoLocked(owner, plaintext);
        }
        return;
    }
    // Host: limit each sender's video rate, then forward only to allowed viewers who watch this camera.
    const auto now = Clock::now();
    if (now - sender.videoRateWindowStart >= std::chrono::seconds(1)) {
        sender.videoRateWindowStart = now;
        sender.videoPacketsInWindow = 0;
    }
    if (++sender.videoPacketsInWindow > maximumVideoPacketsPerSecondFromPeer) return;
    if (!sender.cameraOn || watcherCountLocked(sender.participantId) == 0) return;  // nobody may or wants to see it
    setVideoOwner(plaintext, sender.participantId);  // the host states whose camera this is
    const ParticipantReference owner{sender.participantId, sender.joinGeneration};
    if (localWatching == owner && mayWatchLocked({hostParticipantId, 0}, sender.participantId)) {
        receiveWatchedVideoLocked(sender.participantId, plaintext);
    }
    for (auto& viewer : peers) {
        if (viewer.get() == &sender || !(viewer->watching == owner)) continue;
        if (!mayWatchLocked({viewer->participantId, viewer->joinGeneration}, sender.participantId)) continue;
        VideoPacket packet{};
        // Sent by the network thread after it releases peersMutex, so a slow send never stalls audio.
        if (viewer->channel->sealVideoPacket(plaintext, packet)) forwardedVideoPackets.emplace_back(packet, viewer->address);
    }
}

// ---------------- End-to-end video keys (peersMutex held unless noted) ----------------

std::optional<VideoPublicKey> CallSession::videoPublicKeyOfLocked(const ParticipantReference& person) const {
    if (hosting && person == ParticipantReference{hostParticipantId, 0}) return localVideoKeys.publicKey;
    // Only the key pinned when this person was first seen is used, and never one that has since changed.
    const auto pin = std::make_pair(person.participantId, person.joinGeneration);
    if (std::find(changedVideoKeys.begin(), changedVideoKeys.end(), pin) != changedVideoKeys.end()) return std::nullopt;
    const auto pinned = pinnedVideoKeys.find(pin);
    if (pinned == pinnedVideoKeys.end()) return std::nullopt;
    return pinned->second;
}

void CallSession::rotateMyStreamKeyLocked() {
    myStreamKey = SecureBuffer();  // the old key is wiped
    if (!localCameraOn) return;
    myStreamKey = SecureBuffer(videoKeyBytes);
    randombytes_buf(myStreamKey.data(), myStreamKey.size());
    ++myStreamKeyEpoch;
}

std::optional<StreamKeyMessage> CallSession::wrappedStreamKeyForLocked(const ParticipantReference& viewer) const {
    if (!localCameraOn || myStreamKey.empty()) return std::nullopt;
    const auto viewerKey = videoPublicKeyOfLocked(viewer);
    if (!viewerKey) return std::nullopt;
    const SecureBuffer pairKey = deriveVideoPairKey(localVideoKeys, *viewerKey);
    if (pairKey.empty()) return std::nullopt;
    // To the host the message names the viewer it is for; the host itself sends it naming the owner (itself).
    const ParticipantReference named = hosting ? ParticipantReference{hostParticipantId, 0} : viewer;
    return StreamKeyMessage{named, myStreamKeyEpoch,
                            wrapStreamKey(pairKey, myStreamKey, myStreamKeyEpoch, localVideoKeys.publicKey, *viewerKey)};
}

void CallSession::handleStreamKeyLocked(ConnectedPeer& peer, const StreamKeyMessage& message) {
    ParticipantReference owner{hostParticipantId, 0};
    if (hosting) {
        owner = {peer.participantId, peer.joinGeneration};
        if (!(message.person == ParticipantReference{hostParticipantId, 0})) {
            // For another viewer: the host passes the locked key on and cannot open it.
            if (!mayWatchLocked(message.person, peer.participantId)) return;
            for (auto& viewer : peers) {
                if (viewer->participantId == message.person.participantId && viewer->joinGeneration == message.person.joinGeneration) {
                    pushUrgentLocked(*viewer, encodeControlMessage(StreamKeyMessage{owner, message.keyEpoch, message.wrappedKey}));
                }
            }
            return;
        }
    } else {
        owner = message.person;
    }
    const auto ownerKey = videoPublicKeyOfLocked(owner);
    if (!ownerKey) return;
    const SecureBuffer pairKey = deriveVideoPairKey(localVideoKeys, *ownerKey);
    if (pairKey.empty()) return;
    auto& keys = receivedStreamKeys[owner.participantId];
    if (!keys.empty() && keys.back().ownerGeneration != owner.joinGeneration) {
        keys.clear();
        highestStreamKeyEpoch.erase(owner.participantId);
        lastDecryptedVideoFrame.erase(owner.participantId);
    }
    // Epochs only grow: a repeat of the newest is ignored, anything older is a replay.
    if (const auto highest = highestStreamKeyEpoch.find(owner.participantId);
        highest != highestStreamKeyEpoch.end() && message.keyEpoch <= highest->second) {
        return;
    }
    auto streamKey = unwrapStreamKey(pairKey, message.wrappedKey, message.keyEpoch, *ownerKey, localVideoKeys.publicKey);
    if (!streamKey) return;  // not locked for us (or tampered with, or reflected): ignored
    highestStreamKeyEpoch[owner.participantId] = message.keyEpoch;
    keys.push_back({owner.joinGeneration, message.keyEpoch, std::move(*streamKey)});
    while (keys.size() > 2) keys.pop_front();  // the newest two cover frames in flight during a key change
}

std::vector<std::uint8_t> CallSession::encryptMyVideoFrame(std::span<const std::uint8_t> encodedFrame, std::uint32_t frameNumber,
                                                           bool keyframe) {
    std::lock_guard lock(peersMutex);
    if (!localCameraOn || myStreamKey.empty()) return {};
    return encryptVideoFrame(myStreamKey, myStreamKeyEpoch, frameNumber, keyframe, encodedFrame);
}

std::optional<std::vector<std::uint8_t>> CallSession::decryptVideoFrameFrom(std::uint8_t ownerParticipantId,
                                                                            const ReassembledVideoFrame& frame) {
    std::lock_guard lock(peersMutex);
    const auto keys = receivedStreamKeys.find(ownerParticipantId);
    if (keys == receivedStreamKeys.end() || frame.encoded.size() < protectedFrameHeaderBytes) return std::nullopt;
    // Frames only move forward: an old frame fed again (a replay) is refused.
    if (const auto last = lastDecryptedVideoFrame.find(ownerParticipantId);
        last != lastDecryptedVideoFrame.end() && frame.frameNumber <= last->second) {
        return std::nullopt;
    }
    const std::uint32_t epoch = protectedFrameEpoch(frame.encoded);
    for (const ReceivedStreamKey& known : keys->second) {
        if (known.keyEpoch != epoch) continue;
        auto plaintext = decryptVideoFrame(known.key, frame.frameNumber, frame.keyframe, frame.encoded);
        if (plaintext) lastDecryptedVideoFrame[ownerParticipantId] = frame.frameNumber;
        return plaintext;
    }
    return std::nullopt;  // no key for this frame (not allowed, or the key has not arrived yet)
}

int CallSession::knownStreamKeyCount() {
    std::lock_guard lock(peersMutex);
    int count = 0;
    for (const auto& [owner, keys] : receivedStreamKeys) count += static_cast<int>(keys.size());
    return count;
}

void CallSession::distributeMyStreamKeyLocked() {
    if (!hosting) {
        if (peers.empty()) return;
        for (const ParticipantReference& viewer : localCameraViewers) {
            if (const auto key = wrappedStreamKeyForLocked(viewer)) pushUrgentLocked(*peers.front(), encodeControlMessage(*key));
        }
        return;
    }
    for (auto& viewer : peers) {
        const ParticipantReference reference{viewer->participantId, viewer->joinGeneration};
        if (!mayWatchLocked(reference, hostParticipantId)) continue;
        if (const auto key = wrappedStreamKeyForLocked(reference)) pushUrgentLocked(*viewer, encodeControlMessage(*key));
    }
}

void CallSession::noteVideoPublicKeyLocked(const ParticipantReference& person, const VideoPublicKey& key) {
    if (std::all_of(key.begin(), key.end(), [](std::uint8_t byte) { return byte == 0; })) return;
    const auto pin = std::make_pair(person.participantId, person.joinGeneration);
    const auto pinned = pinnedVideoKeys.find(pin);
    if (pinned == pinnedVideoKeys.end()) {
        pinnedVideoKeys.emplace(pin, key);  // first sight: this is the key the video code is computed from
        return;
    }
    if (pinned->second == key || std::find(changedVideoKeys.begin(), changedVideoKeys.end(), pin) != changedVideoKeys.end()) return;
    // A key that changes mid-call can only be someone (e.g. a dishonest host) trying to get in the middle.
    logWarning("The video key of participant {} changed during the call: no longer trusted", person.participantId);
    changedVideoKeys.push_back(pin);
    receivedStreamKeys.erase(person.participantId);
    rotateMyStreamKeyLocked();  // anything wrapped so far stays with the old key
    distributeMyStreamKeyLocked();
}
