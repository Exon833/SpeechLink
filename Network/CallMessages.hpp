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
//   RosterEntry      [6][participant id][join generation][allows choice][list version][device count][name length][name]
//   RosterDevice     [7][participant id][list version][device index][length][description]
//   RosterEnd        [8][count][participant ids...]
//   ChooseMicrophone [9][participant id][join generation][list version][device index or 0xFF = default]
//   MicrophoneDemand [10][list version][bitmap of device indexes others want to hear]
//
// Joiners send Audio, SourceAudio, Profile, OwnDevice and ChooseMicrophone to the host.
// The host sends Audio (each listener's personal mix), RosterEntry/RosterDevice/RosterEnd and
// MicrophoneDemand to each joiner. Device lists are only shared by people who allow others to choose.
// Participant ids are reused after someone leaves, so every join also gets a "join generation": a choice
// names both, and therefore can never end up applying to a different person who later got the same id.
#pragma once

#include "Crypto/SecureChannel.hpp"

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
}  // namespace VoiceMessageKind

struct ProfileMessage {
    std::string name;
    bool allowsMicrophoneChoice = false;
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceCount = 0;
};
struct OwnDeviceMessage {
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceIndex = 0;
    std::string description;
};
struct RosterEntryMessage {
    std::uint8_t participantId = 0;
    std::uint8_t joinGeneration = 0;
    ProfileMessage profile;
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
    std::uint8_t joinGeneration = 0;
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceIndex = defaultMicrophoneChoice;
};
struct MicrophoneDemandMessage {
    std::uint8_t deviceListVersion = 0;
    std::uint8_t deviceBitmap = 0;
};

using ControlMessage = std::variant<ProfileMessage, OwnDeviceMessage, RosterEntryMessage, RosterDeviceMessage,
                                    RosterEndMessage, ChooseMicrophoneMessage, MicrophoneDemandMessage>;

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
