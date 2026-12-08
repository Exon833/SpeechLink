// SpeechLink - names and microphone choices inside a call. SPDX-License-Identifier: GPL-3.0-or-later
//
// How choosing another person's microphone works:
// 1. Everyone sends the host a Profile: their name, whether others may choose among their microphones,
//    and (only if they allow it) the list of their microphones.
// 2. The host sends every joiner the roster of everyone else, so each listener sees who is in the call
//    and, for people who allow it, their microphones.
// 3. A listener picks one; the choice goes to the host. The host keeps a choice only while the owner
//    still allows choosing and the owner's microphone list has not changed (list version).
// 4. The host tells each owner which of their microphones someone wants (MicrophoneDemand). The owner
//    records those as well, but only while they allow it, and the host mixes each listener's choice
//    into that listener's personal mix. Everyone else keeps hearing the owner's default microphone.
// Consent is checked in three places: when a choice arrives, whenever the demand is computed, and on
// the owner's own computer before it records anything.
#include "Network/CallSession.hpp"

#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <cassert>

namespace {

constexpr std::uint64_t controlMessageEveryNthFrame = 5;  // 10 control packets a second per peer
constexpr std::size_t maximumUrgentControlMessages = 32;   // urgent items repeat in the full cycle, so dropping is safe

std::uint8_t deviceMask(std::uint8_t deviceCount) {
    return static_cast<std::uint8_t>((1u << deviceCount) - 1u);  // deviceCount <= 8
}

std::string displayName(const ProfileMessage& profile, std::uint8_t participantId) {
    if (!profile.name.empty()) return profile.name;
    return participantId == hostParticipantId ? "Host" : std::format("Participant {}", participantId);
}

std::vector<std::string> sharedDescriptions(const ProfileMessage& profile,
                                            const std::array<std::string, maximumSharedMicrophones>& descriptions) {
    if (!profile.allowsMicrophoneChoice) return {};
    return {descriptions.begin(), descriptions.begin() + profile.deviceCount};
}

}  // namespace

// ---------------- Local settings (called from the session thread) ----------------

void CallSession::setLocalProfile(const std::string& name, bool allowsMicrophoneChoice, std::uint8_t deviceListVersion,
                                  const std::vector<std::string>& deviceDescriptions) {
    ProfileMessage updated;
    updated.name = truncateUtf8(name, maximumNameBytes);
    if (!isDisplayableText(updated.name) || isReservedName(updated.name)) updated.name.clear();
    updated.allowsMicrophoneChoice = allowsMicrophoneChoice;
    updated.deviceListVersion = deviceListVersion;
    updated.videoPublicKey = localVideoKeys.publicKey;  // fixed for the call; others need it for end-to-end video
    updated.deviceCount = allowsMicrophoneChoice
        ? static_cast<std::uint8_t>(std::min(deviceDescriptions.size(), maximumSharedMicrophones)) : 0;

    std::lock_guard lock(peersMutex);
    const bool changed = updated.name != localProfile.name || updated.allowsMicrophoneChoice != localProfile.allowsMicrophoneChoice ||
                         updated.deviceListVersion != localProfile.deviceListVersion || updated.deviceCount != localProfile.deviceCount ||
                         updated.videoPublicKey != localProfile.videoPublicKey;
    if (!changed) return;
    const bool consentOrListChanged = updated.allowsMicrophoneChoice != localProfile.allowsMicrophoneChoice ||
                                      updated.deviceListVersion != localProfile.deviceListVersion;
    localProfile = updated;
    localDeviceDescriptions = {};
    for (std::size_t index = 0; index < localProfile.deviceCount; ++index) {
        localDeviceDescriptions[index] = truncateUtf8(deviceDescriptions[index], maximumDeviceDescriptionBytes);
        if (!isDisplayableText(localDeviceDescriptions[index])) localDeviceDescriptions[index] = std::format("Microphone {}", index + 1);
    }
    if (hosting) {
        if (consentOrListChanged) forgetChoicesOfOwnerLocked(hostParticipantId);  // revoking takes effect at once
        announceRosterChangeLocked(hostParticipantId);
    } else {
        if (consentOrListChanged) demandFromHost = 0;  // an old request must not come back after an off/on toggle
        if (!peers.empty()) pushUrgentLocked(*peers.front(), encodeControlMessage(localProfile));  // tell the host right away
    }
    logInfo("Sharing settings: others {} choose my microphone ({} listed)",
            localProfile.allowsMicrophoneChoice ? "may" : "may not", localProfile.deviceCount);
}

void CallSession::chooseMicrophone(std::uint8_t ownerParticipantId, std::uint8_t deviceIndex) {
    std::lock_guard lock(peersMutex);
    if (hosting) {
        const auto owner = std::find_if(peers.begin(), peers.end(),
                                        [&](const auto& peer) { return peer->participantId == ownerParticipantId; });
        if (owner == peers.end()) return;
        if (deviceIndex != defaultMicrophoneChoice &&
            isValidChoiceLocked(nullptr, ownerParticipantId, (*owner)->joinGeneration, (*owner)->profile.deviceListVersion,
                                deviceIndex)) {
            localChoices[ownerParticipantId] = deviceIndex;
        } else {
            localChoices.erase(ownerParticipantId);
        }
        return;
    }
    const auto entry = roster.find(ownerParticipantId);
    if (entry == roster.end() || peers.empty()) return;
    const bool allowed = entry->second.profile.allowsMicrophoneChoice && deviceIndex < entry->second.profile.deviceCount;
    if (deviceIndex != defaultMicrophoneChoice && allowed) {
        localChoices[ownerParticipantId] = deviceIndex;
    } else {
        localChoices.erase(ownerParticipantId);
        deviceIndex = defaultMicrophoneChoice;
    }
    pushUrgentLocked(*peers.front(), encodeControlMessage(ChooseMicrophoneMessage{
        ownerParticipantId, entry->second.joinGeneration, entry->second.profile.deviceListVersion, deviceIndex}));
}

std::uint8_t CallSession::microphonesWantedFromMe() {
    std::lock_guard lock(peersMutex);
    return microphonesWantedFromMeLocked();
}

std::pair<std::uint8_t, std::uint8_t> CallSession::microphonesWantedFromMeWithListVersion() {
    std::lock_guard lock(peersMutex);
    return {microphonesWantedFromMeLocked(), localProfile.deviceListVersion};
}

void CallSession::pushUrgentLocked(ConnectedPeer& peer, const ChannelPlaintext& message) {
    peer.urgentControlMessages.push_back(message);
    while (peer.urgentControlMessages.size() > maximumUrgentControlMessages) peer.urgentControlMessages.pop_front();
}

RosterEndMessage CallSession::rosterEndForLocked(const ConnectedPeer& recipient) const {
    RosterEndMessage endMarker;
    endMarker.participantIds.push_back(hostParticipantId);
    for (const auto& other : peers) {
        if (other.get() != &recipient) endMarker.participantIds.push_back(other->participantId);
    }
    return endMarker;
}

void CallSession::announceRosterChangeLocked(std::optional<std::uint8_t> changedParticipantId) {
    if (!hosting) return;
    for (auto& recipient : peers) {
        if (changedParticipantId && *changedParticipantId != recipient->participantId) {
            const ParticipantReference recipientReference{recipient->participantId, recipient->joinGeneration};
            if (*changedParticipantId == hostParticipantId) {
                pushUrgentLocked(*recipient, encodeControlMessage(RosterEntryMessage{
                    hostParticipantId, 0, localProfile, mayWatchLocked(recipientReference, hostParticipantId)}));
            } else {
                for (const auto& changed : peers) {
                    if (changed->participantId != *changedParticipantId) continue;
                    pushUrgentLocked(*recipient, encodeControlMessage(RosterEntryMessage{
                        changed->participantId, changed->joinGeneration, changed->profile,
                        mayWatchLocked(recipientReference, changed->participantId)}));
                }
            }
        }
        pushUrgentLocked(*recipient, encodeControlMessage(rosterEndForLocked(*recipient)));  // drops people who left
    }
}

// ---------------- Consent checks (peersMutex held) ----------------

bool CallSession::isValidChoiceLocked(const ConnectedPeer* listener, std::uint8_t ownerId, JoinGeneration joinGeneration,
                                      std::uint8_t version, std::uint8_t deviceIndex) const {
    if (deviceIndex >= maximumSharedMicrophones) return false;
    if (ownerId == hostParticipantId) {
        return listener != nullptr && joinGeneration == 0 && localProfile.allowsMicrophoneChoice &&
               version == localProfile.deviceListVersion && deviceIndex < localProfile.deviceCount;
    }
    for (const auto& owner : peers) {
        if (owner->participantId != ownerId || owner.get() == listener) continue;
        // The join generation ties the choice to this exact person, not just to the reused id.
        return owner->joinGeneration == joinGeneration && owner->profile.allowsMicrophoneChoice &&
               version == owner->profile.deviceListVersion && deviceIndex < owner->profile.deviceCount;
    }
    return false;
}

std::uint8_t CallSession::effectiveChoiceLocked(const ConnectedPeer* listener, std::uint8_t ownerParticipantId) const {
    const auto& choices = listener != nullptr ? listener->chosenMicrophones : localChoices;
    const auto choice = choices.find(ownerParticipantId);
    if (choice == choices.end()) return defaultMicrophoneChoice;
    // Re-checked every time, so a revoked consent can never leave an old choice active.
    if (ownerParticipantId == hostParticipantId) {
        return localProfile.allowsMicrophoneChoice && choice->second < localProfile.deviceCount ? choice->second
                                                                                                 : defaultMicrophoneChoice;
    }
    for (const auto& owner : peers) {
        if (owner->participantId == ownerParticipantId) {
            return owner->profile.allowsMicrophoneChoice && choice->second < owner->profile.deviceCount ? choice->second
                                                                                                         : defaultMicrophoneChoice;
        }
    }
    return defaultMicrophoneChoice;
}

std::uint8_t CallSession::microphonesWantedFromMeLocked() const {
    if (!localProfile.allowsMicrophoneChoice) return 0;
    if (!hosting) {
        if (demandFromHostVersion != localProfile.deviceListVersion) return 0;
        return demandFromHost & deviceMask(localProfile.deviceCount);
    }
    std::uint8_t wanted = 0;
    for (const auto& listener : peers) {
        const std::uint8_t choice = effectiveChoiceLocked(listener.get(), hostParticipantId);
        if (choice != defaultMicrophoneChoice) wanted |= static_cast<std::uint8_t>(1u << choice);
    }
    return wanted;
}

std::uint8_t CallSession::microphonesWantedFromPeerLocked(const ConnectedPeer& owner) const {
    if (!owner.profile.allowsMicrophoneChoice) return 0;
    std::uint8_t wanted = 0;
    const std::uint8_t hostChoice = effectiveChoiceLocked(nullptr, owner.participantId);
    if (hostChoice != defaultMicrophoneChoice) wanted |= static_cast<std::uint8_t>(1u << hostChoice);
    for (const auto& listener : peers) {
        if (listener.get() == &owner) continue;
        const std::uint8_t choice = effectiveChoiceLocked(listener.get(), owner.participantId);
        if (choice != defaultMicrophoneChoice) wanted |= static_cast<std::uint8_t>(1u << choice);
    }
    return wanted;
}

void CallSession::forgetChoicesOfOwnerLocked(std::uint8_t ownerId) {
    for (auto& listener : peers) listener->chosenMicrophones.erase(ownerId);
    localChoices.erase(ownerId);
}

std::uint8_t CallSession::lowestFreeParticipantIdLocked() const {
    for (std::uint8_t candidate = 1; candidate < maximumRosterParticipants; ++candidate) {
        const bool taken = std::any_of(peers.begin(), peers.end(), [&](const auto& peer) { return peer->participantId == candidate; });
        if (!taken) return candidate;
    }
    assert(false && "more joiners than participant ids; the join limit should make this impossible");
    return static_cast<std::uint8_t>(maximumRosterParticipants - 1);
}

// ---------------- Incoming messages (network thread, peersMutex held) ----------------

void CallSession::applyPeerProfileLocked(ConnectedPeer& peer, const ProfileMessage& receivedProfile) {
    ProfileMessage profile = receivedProfile;
    if (isReservedName(profile.name)) profile.name.clear();  // nobody may pose as "Host" or "Participant 3"
    // Only a real change counts: the same profile arrives again with every full-state cycle.
    const bool consentRevoked = peer.profile.allowsMicrophoneChoice && !profile.allowsMicrophoneChoice;
    if (consentRevoked || profile.deviceListVersion != peer.profile.deviceListVersion) {
        peer.deviceDescriptions = {};
        peer.otherMicrophoneStreams = {};
        peer.lastSentDemand = -1;  // resend the (now empty or re-checked) demand
        forgetChoicesOfOwnerLocked(peer.participantId);
    }
    const bool changed = profile.name != peer.profile.name || profile.allowsMicrophoneChoice != peer.profile.allowsMicrophoneChoice ||
                         profile.deviceListVersion != peer.profile.deviceListVersion ||
                         profile.deviceCount != peer.profile.deviceCount || profile.videoPublicKey != peer.profile.videoPublicKey;
    noteVideoPublicKeyLocked({peer.participantId, peer.joinGeneration}, profile.videoPublicKey);
    if (profile.name != peer.profile.name) logInfo("{} is called \"{}\"", peer.label, profile.name);
    peer.profile = profile;
    if (changed) announceRosterChangeLocked(peer.participantId);
}

void CallSession::handleSharingMessageLocked(ConnectedPeer& peer, const ChannelPlaintext& plaintext) {
    if (plaintext[0] == VoiceMessageKind::SourceAudio) {
        const std::uint8_t deviceIndex = plaintext[1];
        // Accepted only for microphones a listener chose and the owner allows; anything else is dropped.
        if (!hosting || plaintext[2] != encodedVoiceFrameBytes || deviceIndex >= maximumSharedMicrophones ||
            !(microphonesWantedFromPeerLocked(peer) & (1u << deviceIndex))) {
            return;
        }
        auto& stream = peer.otherMicrophoneStreams[deviceIndex];
        if (!stream) stream = std::make_unique<IncomingVoiceStream>();
        EncodedVoiceFrame frame{};
        std::copy_n(plaintext.begin() + 3, encodedVoiceFrameBytes, frame.begin());
        stream->receivedFrames.push_back(frame);
        while (stream->receivedFrames.size() > 6) stream->receivedFrames.pop_front();
        return;
    }
    const auto message = decodeControlMessage(plaintext);
    if (!message) {
        if (peer.malformedMessageCount++ % 500 == 0) {  // throttled: a peer could send these at line rate
            logWarning("Authentic but malformed message from {} (kind {}, {} so far)", peer.label, plaintext[0],
                       peer.malformedMessageCount);
        }
        return;
    }
    if (handleCameraMessageLocked(peer, *message)) return;
    if (hosting) {
        if (const auto* profile = std::get_if<ProfileMessage>(&*message)) {
            applyPeerProfileLocked(peer, *profile);
        } else if (const auto* device = std::get_if<OwnDeviceMessage>(&*message)) {
            if (peer.profile.allowsMicrophoneChoice && device->deviceListVersion == peer.profile.deviceListVersion &&
                device->deviceIndex < peer.profile.deviceCount) {
                peer.deviceDescriptions[device->deviceIndex] = device->description;
            }
        } else if (const auto* choice = std::get_if<ChooseMicrophoneMessage>(&*message)) {
            if (isValidChoiceLocked(&peer, choice->participantId, choice->joinGeneration, choice->deviceListVersion,
                                    choice->deviceIndex)) {
                peer.chosenMicrophones[choice->participantId] = choice->deviceIndex;
            } else {
                peer.chosenMicrophones.erase(choice->participantId);  // default, or no longer allowed
            }
        }
        return;  // roster and demand messages only travel from the host
    }
    if (const auto* entry = std::get_if<RosterEntryMessage>(&*message)) {
        RosterParticipant& known = roster[entry->participantId];
        // A new join generation is a different person on a reused id: forget everything about the old one.
        if (entry->joinGeneration != known.joinGeneration || !entry->profile.allowsMicrophoneChoice ||
            entry->profile.deviceListVersion != known.profile.deviceListVersion) {
            known.deviceDescriptions = {};
            localChoices.erase(entry->participantId);
        }
        if (entry->joinGeneration != known.joinGeneration) receivedStreamKeys.erase(entry->participantId);  // a different person
        noteVideoPublicKeyLocked({entry->participantId, entry->joinGeneration}, entry->profile.videoPublicKey);
        known.joinGeneration = entry->joinGeneration;
        known.profile = entry->profile;
        known.cameraAvailableToMe = entry->cameraAvailableToYou;
    } else if (const auto* device = std::get_if<RosterDeviceMessage>(&*message)) {
        const auto known = roster.find(device->participantId);
        if (known != roster.end() && known->second.profile.allowsMicrophoneChoice &&
            device->device.deviceListVersion == known->second.profile.deviceListVersion &&
            device->device.deviceIndex < known->second.profile.deviceCount) {
            known->second.deviceDescriptions[device->device.deviceIndex] = device->device.description;
        }
    } else if (const auto* end = std::get_if<RosterEndMessage>(&*message)) {
        std::erase_if(roster, [&](const auto& rosterEntry) {
            const bool stillThere = std::find(end->participantIds.begin(), end->participantIds.end(), rosterEntry.first) !=
                                    end->participantIds.end();
            if (!stillThere) localChoices.erase(rosterEntry.first);
            return !stillThere;
        });
    } else if (const auto* demand = std::get_if<MicrophoneDemandMessage>(&*message)) {
        demandFromHost = demand->deviceBitmap;
        demandFromHostVersion = demand->deviceListVersion;
    }
}

// ---------------- Outgoing control messages (audio thread, peersMutex held) ----------------

bool CallSession::sealOtherMicrophoneAudioLocked(ConnectedPeer& peer, std::uint8_t deviceIndex,
                                                 std::span<const unsigned char> encodedFrame, ChannelPacket& packetOut) {
    static_assert(encodedVoiceFrameBytes + 3 <= channelPlaintextBytes);
    if (encodedFrame.size() != encodedVoiceFrameBytes) return false;
    ChannelPlaintext plaintext{};
    plaintext[0] = VoiceMessageKind::SourceAudio;
    plaintext[1] = deviceIndex;
    plaintext[2] = static_cast<unsigned char>(encodedVoiceFrameBytes);
    std::copy(encodedFrame.begin(), encodedFrame.end(), plaintext.begin() + 3);
    return peer.channel->sealPacket(plaintext, packetOut);
}

void CallSession::refillControlQueueLocked(ConnectedPeer& peer) {
    auto& queue = peer.controlQueue;
    if (!hosting) {
        queue.push_back(encodeControlMessage(localProfile));
        for (std::uint8_t index = 0; index < localProfile.deviceCount; ++index) {
            queue.push_back(encodeControlMessage(OwnDeviceMessage{localProfile.deviceListVersion, index, localDeviceDescriptions[index]}));
        }
        queue.push_back(encodeControlMessage(CameraStateMessage{localCameraOn, localCameraViewers}));
        for (const ParticipantReference& viewer : localCameraViewers) {
            if (const auto key = wrappedStreamKeyForLocked(viewer)) queue.push_back(encodeControlMessage(*key));
        }
        queue.push_back(encodeControlMessage(WatchCameraMessage{localWatching}));
        for (const auto& [ownerId, known] : roster) {
            const auto choice = localChoices.find(ownerId);
            queue.push_back(encodeControlMessage(ChooseMicrophoneMessage{ownerId, known.joinGeneration, known.profile.deviceListVersion,
                choice != localChoices.end() ? choice->second : defaultMicrophoneChoice}));
        }
        return;
    }
    // Host: the roster of everyone except this joiner, then the end marker that lets joiners drop people who left.
    const ParticipantReference recipientReference{peer.participantId, peer.joinGeneration};
    if (mayWatchLocked(recipientReference, hostParticipantId)) {
        if (const auto key = wrappedStreamKeyForLocked(recipientReference)) queue.push_back(encodeControlMessage(*key));
    }
    queue.push_back(encodeControlMessage(VideoDemandMessage{static_cast<std::uint8_t>(watcherCountLocked(peer.participantId))}));
    auto addRosterEntry = [&](std::uint8_t id, JoinGeneration joinGeneration, const ProfileMessage& profile,
                              const std::array<std::string, maximumSharedMicrophones>& descriptions) {
        queue.push_back(encodeControlMessage(RosterEntryMessage{id, joinGeneration, profile, mayWatchLocked(recipientReference, id)}));
        for (std::uint8_t index = 0; profile.allowsMicrophoneChoice && index < profile.deviceCount; ++index) {
            queue.push_back(encodeControlMessage(
                RosterDeviceMessage{id, OwnDeviceMessage{profile.deviceListVersion, index, descriptions[index]}}));
        }
    };
    addRosterEntry(hostParticipantId, 0, localProfile, localDeviceDescriptions);
    for (const auto& other : peers) {
        if (other.get() != &peer) addRosterEntry(other->participantId, other->joinGeneration, other->profile, other->deviceDescriptions);
    }
    queue.push_back(encodeControlMessage(rosterEndForLocked(peer)));
}

void CallSession::appendDueControlPacketsLocked(std::vector<std::pair<ChannelPacket, PeerAddress>>& outgoing) {
    if (++audioFrameCount % controlMessageEveryNthFrame != 0) return;
    for (auto& peerPointer : peers) {
        ConnectedPeer& peer = *peerPointer;
        if (hosting) {
            // A changed demand jumps the queue, so a listener's choice takes effect within about 100 ms.
            const int demand = microphonesWantedFromPeerLocked(peer);
            if (demand != peer.lastSentDemand) {
                pushUrgentLocked(peer, encodeControlMessage(
                    MicrophoneDemandMessage{peer.profile.deviceListVersion, static_cast<std::uint8_t>(demand)}));
                peer.lastSentDemand = demand;
            }
            const int videoDemand = watcherCountLocked(peer.participantId);
            if (videoDemand != peer.lastSentVideoDemand) {  // start or stop that person's camera stream quickly
                pushUrgentLocked(peer, encodeControlMessage(VideoDemandMessage{static_cast<std::uint8_t>(videoDemand)}));
                peer.lastSentVideoDemand = videoDemand;
            }
        }
        // Changes first, but never more than 3 in a row, so the full-state cycle (names, lists) always progresses.
        const bool sendUrgent = !peer.urgentControlMessages.empty() && peer.urgentMessagesInARow < 3;
        peer.urgentMessagesInARow = sendUrgent ? peer.urgentMessagesInARow + 1 : 0;
        auto& source = sendUrgent ? peer.urgentControlMessages : peer.controlQueue;
        if (source.empty()) refillControlQueueLocked(peer);
        ChannelPacket packet{};
        if (peer.channel->sealPacket(source.front(), packet)) outgoing.emplace_back(packet, peer.address);
        source.pop_front();
    }
}

// ---------------- What the window shows ----------------

std::vector<ParticipantInfo> CallSession::participantList() {
    std::lock_guard lock(peersMutex);
    std::vector<ParticipantInfo> list;
    if (hosting) {
        for (const auto& peer : peers) {
            ParticipantInfo info;
            info.participantId = peer->participantId;
            info.name = displayName(peer->profile, peer->participantId);
            info.detail = std::format("Participant {}, {}", peer->participantId, peer->address.toString());
            info.checkCode = peer->checkCode;
            info.level = peer->level;
            info.levelKnown = true;
            info.allowsMicrophoneChoice = peer->profile.allowsMicrophoneChoice;
            info.microphones = sharedDescriptions(peer->profile, peer->deviceDescriptions);
            info.chosenMicrophone = effectiveChoiceLocked(nullptr, peer->participantId);
            info.joinGeneration = peer->joinGeneration;
            const auto pinned = videoPublicKeyOfLocked({peer->participantId, peer->joinGeneration});
            info.videoCode = pinned ? videoVerificationCode(localVideoKeys.publicKey, *pinned) : std::string();
            info.videoKeyChanged = !pinned && pinnedVideoKeys.contains({peer->participantId, peer->joinGeneration});
            const ParticipantReference reference{peer->participantId, peer->joinGeneration};
            info.cameraAvailable = mayWatchLocked({hostParticipantId, 0}, peer->participantId);
            info.mayWatchMyCamera = std::find(localCameraViewers.begin(), localCameraViewers.end(), reference) != localCameraViewers.end();
            info.watchingThem = localWatching == reference;
            list.push_back(std::move(info));
        }
        return list;
    }
    for (const auto& [id, known] : roster) {
        ParticipantInfo info;
        info.participantId = id;
        info.name = displayName(known.profile, id);
        info.detail = id == hostParticipantId ? "Host" : std::format("Participant {}", id);
        if (id == hostParticipantId && !peers.empty()) info.checkCode = peers.front()->checkCode;
        info.allowsMicrophoneChoice = known.profile.allowsMicrophoneChoice;
        info.microphones = sharedDescriptions(known.profile, known.deviceDescriptions);
        const auto choice = localChoices.find(id);
        info.chosenMicrophone = choice != localChoices.end() ? choice->second : defaultMicrophoneChoice;
        const ParticipantReference reference{id, known.joinGeneration};
        info.joinGeneration = known.joinGeneration;
        const auto pinned = videoPublicKeyOfLocked({id, known.joinGeneration});
        info.videoCode = pinned ? videoVerificationCode(localVideoKeys.publicKey, *pinned) : std::string();
        info.videoKeyChanged = !pinned && pinnedVideoKeys.contains({id, known.joinGeneration});
        info.cameraAvailable = known.cameraAvailableToMe;
        info.mayWatchMyCamera = std::find(localCameraViewers.begin(), localCameraViewers.end(), reference) != localCameraViewers.end();
        info.watchingThem = localWatching == reference;
        list.push_back(std::move(info));
    }
    if (roster.empty() && !peers.empty()) {  // before the first roster arrives, still show the host link
        ParticipantInfo host;
        host.name = "Host";
        host.detail = "Host";
        host.checkCode = peers.front()->checkCode;
        list.push_back(std::move(host));
    }
    return list;
}
