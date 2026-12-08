// SpeechLink - the messages carried inside the encrypted channel, besides voice.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Every message is one fixed-size plaintext (96 bytes, zero padded), so an observer sees the
// same packet size for speech, names, microphone lists and choices. Byte 0 is the kind.
//
//   Audio            [1][length][Opus frame]                                  default microphone
//   HangUp           [2]
//   SourceAudio      [3][device index][length][Opus frame]                     another microphone
//   Profile          [4][allows choice][list version][device count][name length][name]
//   OwnDevice        [5][list version][device index][length][description]
//   RosterEntry      [6][participant id][join generation, 2 bytes][allows choice][list version][device count]
//                    [camera available to you][name length][name]
//   RosterDevice     [7][participant id][list version][device index][length][description]
//   RosterEnd        [8][count][participant ids...]
//   ChooseMicrophone [9][participant id][join generation, 2 bytes][list version][device index or 0xFF = default]
//   MicrophoneDemand [10][list version][bitmap of device indexes others want to hear]
//   CameraState      [11][camera on][count][(participant id, join generation 2 bytes) of each allowed viewer...]
//   WatchCamera      [12][participant id or 0xFF = nobody][join generation, 2 bytes]
//   VideoDemand      [13][number of allowed viewers watching; 0 = send no video]
//   KeyframeRequest  [14]
//   StreamKey        [15][participant id][join generation, 2 bytes][key epoch, 4 bytes][wrapped stream key, 72 bytes]
//                    (to the host: id = the viewer it is for; from the host: id = the camera's owner)
// Profile and RosterEntry also carry the person's video public key at byte 40 / 48 (zeros = none yet).
//
// Joiners send Audio, SourceAudio, Profile, OwnDevice and ChooseMicrophone to the host.
// The host sends Audio (each listener's personal mix), RosterEntry/RosterDevice/RosterEnd and
// MicrophoneDemand to each joiner. Device lists are only shared by people who allow others to choose.
// Participant ids are reused after someone leaves, so every join also gets a "join generation": a choice
// names both, and therefore can never end up applying to a different person who later got the same id.
#pragma once

#include "Crypto/SecureChannel.hpp"
#include "Crypto/VideoEndToEnd.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

constexpr std::size_t maximumNameBytes = 32;
constexpr std::size_t maximumDeviceDescriptionBytes = 60;
constexpr std::size_t maximumSharedMicrophones = 8;
constexpr std::size_t maximumRosterParticipants = 16;
constexpr std::uint8_t defaultMicrophoneChoice = 0xFF;
constexpr std::uint8_t hostParticipantId = 0;
constexpr std::uint8_t noCameraWatched = 0xFF;
using JoinGeneration = std::uint16_t;  // 16 bits: an (id, generation) pair does not come back within a call

namespace VoiceMessageKind {
constexpr unsigned char Audio = 1;
constexpr unsigned char HangUp = 2;
constexpr unsigned char SourceAudio = 3;
constexpr unsigned char Profile = 4;
constexpr unsigned char OwnDevice = 5;
constexpr unsigned char RosterEntry = 6;
constexpr unsigned char RosterDevice = 7;
constexpr unsigned char RosterEnd = 8;
constexpr unsigned char ChooseMicrophone = 9;
constexpr unsigned char MicrophoneDemand = 10;
constexpr unsigned char CameraState = 11;
constexpr unsigned char WatchCamera = 12;
constexpr unsigned char VideoDemand = 13;
constexpr unsigned char KeyframeRequest = 14;
constexpr unsigned char StreamKey = 15;
}  // namespace VoiceMessageKind

struct ProfileMessage {
    std::string name;
    bool allowsMicrophoneChoice = false;
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceCount = 0;
    VideoPublicKey videoPublicKey{};  // for end-to-end video (see Crypto/VideoEndToEnd.hpp); zeros = none yet
};
struct OwnDeviceMessage {
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceIndex = 0;
    std::string description;
};
struct RosterEntryMessage {
    std::uint8_t participantId = 0;
    JoinGeneration joinGeneration = 0;
    ProfileMessage profile;
    bool cameraAvailableToYou = false;  // computed for each recipient: camera on and this recipient allowed
};
struct RosterDeviceMessage {
    std::uint8_t participantId = 0;
    OwnDeviceMessage device;
};
struct RosterEndMessage {
    std::vector<std::uint8_t> participantIds;
};
struct ChooseMicrophoneMessage {
    std::uint8_t participantId = 0;
    JoinGeneration joinGeneration = 0;
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceIndex = defaultMicrophoneChoice;
};
struct MicrophoneDemandMessage {
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceBitmap = 0;
};
struct ParticipantReference {  // one exact person: the id plus the join generation (ids are reused)
    std::uint8_t participantId = 0;
    JoinGeneration joinGeneration = 0;
    bool operator==(const ParticipantReference&) const = default;
};
struct CameraStateMessage {
    bool cameraOn = false;
    std::vector<ParticipantReference> allowedViewers;  // at most 15
};
struct WatchCameraMessage {
    ParticipantReference owner{noCameraWatched, 0};
};
struct VideoDemandMessage {
    std::uint8_t watcherCount = 0;
};
struct KeyframeRequestMessage {};
struct StreamKeyMessage {
    ParticipantReference person;
    std::uint32_t keyEpoch = 0;
    std::array<std::uint8_t, wrappedStreamKeyBytes> wrappedKey{};
};

using ControlMessage = std::variant<ProfileMessage, OwnDeviceMessage, RosterEntryMessage, RosterDeviceMessage,
                                    RosterEndMessage, ChooseMicrophoneMessage, MicrophoneDemandMessage, CameraStateMessage,
                                    WatchCameraMessage, VideoDemandMessage, KeyframeRequestMessage, StreamKeyMessage>;

// Inputs longer than the limits are cut at a UTF-8 character boundary.
ChannelPlaintext encodeControlMessage(const ControlMessage& message);
// Strict: wrong kind, out-of-range numbers, bad lengths or unsafe text give nothing.
std::optional<ControlMessage> decodeControlMessage(const ChannelPlaintext& plaintext);

// True for well-formed UTF-8 without control, invisible or direction-changing characters (safe to show).
bool isDisplayableText(std::string_view text);
// Names that would imitate what the window itself shows ("Host", "Participant 3") are not allowed.
bool isReservedName(std::string_view name);
// Cuts text to at most maximumBytes without splitting a UTF-8 character.
std::string truncateUtf8(std::string_view text, std::size_t maximumBytes);
