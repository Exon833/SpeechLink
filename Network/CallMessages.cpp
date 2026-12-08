// SpeechLink - the messages carried inside the encrypted channel, besides voice.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "Network/CallMessages.hpp"

#include <algorithm>
#include <cctype>

namespace {

// Writes one length-prefixed text field and returns the position after it.
std::size_t writeText(ChannelPlaintext& plaintext, std::size_t position, std::string_view text, std::size_t maximumBytes) {
    const std::string cut = truncateUtf8(text, std::min(maximumBytes, plaintext.size() - position - 1));
    plaintext[position] = static_cast<unsigned char>(cut.size());
    std::copy(cut.begin(), cut.end(), plaintext.begin() + static_cast<std::ptrdiff_t>(position + 1));
    return position + 1 + cut.size();
}

// Reads one length-prefixed text field; nothing if it is too long, runs off the end or is unsafe to show.
std::optional<std::string> readText(const ChannelPlaintext& plaintext, std::size_t position, std::size_t maximumBytes) {
    if (position >= plaintext.size()) return std::nullopt;
    const std::size_t length = plaintext[position];
    if (length > maximumBytes || position + 1 + length > plaintext.size()) return std::nullopt;
    std::string text(plaintext.begin() + static_cast<std::ptrdiff_t>(position + 1),
                     plaintext.begin() + static_cast<std::ptrdiff_t>(position + 1 + length));
    if (!isDisplayableText(text)) return std::nullopt;
    return text;
}

bool isValidDeviceIndex(std::uint8_t index) { return index < maximumSharedMicrophones; }
bool isValidDeviceCount(std::uint8_t count) { return count <= maximumSharedMicrophones; }
bool isValidParticipantId(std::uint8_t id) { return id < maximumRosterParticipants; }
void writeGeneration(ChannelPlaintext& plaintext, std::size_t position, JoinGeneration generation) {
    plaintext[position] = static_cast<unsigned char>(generation >> 8);
    plaintext[position + 1] = static_cast<unsigned char>(generation & 0xFF);
}
JoinGeneration readGeneration(const ChannelPlaintext& plaintext, std::size_t position) {
    return static_cast<JoinGeneration>((plaintext[position] << 8) | plaintext[position + 1]);
}

}  // namespace

bool isDisplayableText(std::string_view text) {
    for (std::size_t position = 0; position < text.size();) {
        const auto lead = static_cast<unsigned char>(text[position]);
        std::size_t extraBytes = 0;
        std::uint32_t codePoint = 0;
        if (lead < 0x80) {
            codePoint = lead;
        } else if ((lead & 0xE0) == 0xC0) {
            extraBytes = 1;
            codePoint = lead & 0x1F;
        } else if ((lead & 0xF0) == 0xE0) {
            extraBytes = 2;
            codePoint = lead & 0x0F;
        } else if ((lead & 0xF8) == 0xF0) {
            extraBytes = 3;
            codePoint = lead & 0x07;
        } else {
            return false;
        }
        if (position + extraBytes >= text.size() && extraBytes > 0) return false;  // character cut off at the end
        for (std::size_t index = 1; index <= extraBytes; ++index) {
            const auto continuation = static_cast<unsigned char>(text[position + index]);
            if ((continuation & 0xC0) != 0x80) return false;
            codePoint = (codePoint << 6) | (continuation & 0x3F);
        }
        const std::uint32_t smallestForLength[] = {0, 0x80, 0x800, 0x10000};
        if (codePoint < smallestForLength[extraBytes] || codePoint > 0x10FFFF ||
            (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
            return false;  // overlong, out of range or surrogate
        }
        // Control, invisible and direction-changing characters could mislead what the window shows.
        const bool control = codePoint < 0x20 || (codePoint >= 0x7F && codePoint < 0xA0);
        const bool invisibleOrFormat = codePoint == 0x00AD || codePoint == 0x061C || codePoint == 0x180E ||
                                       (codePoint >= 0x200B && codePoint <= 0x200F) || (codePoint >= 0x2028 && codePoint <= 0x202E) ||
                                       (codePoint >= 0x2060 && codePoint <= 0x206F) || codePoint == 0xFEFF ||
                                       (codePoint >= 0xFFF9 && codePoint <= 0xFFFB) || (codePoint >= 0xE0000 && codePoint <= 0xE007F);
        if (control || invisibleOrFormat) return false;
        position += 1 + extraBytes;
    }
    return true;
}

bool isReservedName(std::string_view name) {
    std::string lower;
    for (const char character : name) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    while (!lower.empty() && lower.back() == ' ') lower.pop_back();
    while (!lower.empty() && lower.front() == ' ') lower.erase(0, 1);
    if (lower == "host" || lower.starts_with("host ") || lower.starts_with("host(")) return true;
    return lower.starts_with("participant");
}

std::string truncateUtf8(std::string_view text, std::size_t maximumBytes) {
    if (text.size() <= maximumBytes) return std::string(text);
    std::size_t cut = maximumBytes;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0) == 0x80) --cut;  // do not split a character
    return std::string(text.substr(0, cut));
}

ChannelPlaintext encodeControlMessage(const ControlMessage& message) {
    ChannelPlaintext plaintext{};
    std::visit([&](const auto& content) {
        using Type = std::decay_t<decltype(content)>;
        if constexpr (std::is_same_v<Type, ProfileMessage>) {
            plaintext[0] = VoiceMessageKind::Profile;
            plaintext[1] = content.allowsMicrophoneChoice ? 1 : 0;
            plaintext[2] = content.deviceListVersion;
            plaintext[3] = content.deviceCount;
            writeText(plaintext, 4, content.name, maximumNameBytes);
            std::copy(content.videoPublicKey.begin(), content.videoPublicKey.end(), plaintext.begin() + 40);
        } else if constexpr (std::is_same_v<Type, OwnDeviceMessage>) {
            plaintext[0] = VoiceMessageKind::OwnDevice;
            plaintext[1] = content.deviceListVersion;
            plaintext[2] = content.deviceIndex;
            writeText(plaintext, 3, content.description, maximumDeviceDescriptionBytes);
        } else if constexpr (std::is_same_v<Type, RosterEntryMessage>) {
            plaintext[0] = VoiceMessageKind::RosterEntry;
            plaintext[1] = content.participantId;
            writeGeneration(plaintext, 2, content.joinGeneration);
            plaintext[4] = content.profile.allowsMicrophoneChoice ? 1 : 0;
            plaintext[5] = content.profile.deviceListVersion;
            plaintext[6] = content.profile.deviceCount;
            plaintext[7] = content.cameraAvailableToYou ? 1 : 0;
            writeText(plaintext, 8, content.profile.name, maximumNameBytes);
            std::copy(content.profile.videoPublicKey.begin(), content.profile.videoPublicKey.end(), plaintext.begin() + 48);
        } else if constexpr (std::is_same_v<Type, RosterDeviceMessage>) {
            plaintext[0] = VoiceMessageKind::RosterDevice;
            plaintext[1] = content.participantId;
            plaintext[2] = content.device.deviceListVersion;
            plaintext[3] = content.device.deviceIndex;
            writeText(plaintext, 4, content.device.description, maximumDeviceDescriptionBytes);
        } else if constexpr (std::is_same_v<Type, RosterEndMessage>) {
            plaintext[0] = VoiceMessageKind::RosterEnd;
            const std::size_t count = std::min(content.participantIds.size(), maximumRosterParticipants);
            plaintext[1] = static_cast<unsigned char>(count);
            std::copy_n(content.participantIds.begin(), count, plaintext.begin() + 2);
        } else if constexpr (std::is_same_v<Type, ChooseMicrophoneMessage>) {
            plaintext[0] = VoiceMessageKind::ChooseMicrophone;
            plaintext[1] = content.participantId;
            writeGeneration(plaintext, 2, content.joinGeneration);
            plaintext[4] = content.deviceListVersion;
            plaintext[5] = content.deviceIndex;
        } else if constexpr (std::is_same_v<Type, MicrophoneDemandMessage>) {
            plaintext[0] = VoiceMessageKind::MicrophoneDemand;
            plaintext[1] = content.deviceListVersion;
            plaintext[2] = content.deviceBitmap;
        } else if constexpr (std::is_same_v<Type, CameraStateMessage>) {
            plaintext[0] = VoiceMessageKind::CameraState;
            plaintext[1] = content.cameraOn ? 1 : 0;
            const std::size_t count = std::min(content.allowedViewers.size(), maximumRosterParticipants - 1);
            plaintext[2] = static_cast<unsigned char>(count);
            for (std::size_t index = 0; index < count; ++index) {
                plaintext[3 + 3 * index] = content.allowedViewers[index].participantId;
                writeGeneration(plaintext, 4 + 3 * index, content.allowedViewers[index].joinGeneration);
            }
        } else if constexpr (std::is_same_v<Type, WatchCameraMessage>) {
            plaintext[0] = VoiceMessageKind::WatchCamera;
            plaintext[1] = content.owner.participantId;
            writeGeneration(plaintext, 2, content.owner.joinGeneration);
        } else if constexpr (std::is_same_v<Type, VideoDemandMessage>) {
            plaintext[0] = VoiceMessageKind::VideoDemand;
            plaintext[1] = content.watcherCount;
        } else if constexpr (std::is_same_v<Type, KeyframeRequestMessage>) {
            plaintext[0] = VoiceMessageKind::KeyframeRequest;
        } else if constexpr (std::is_same_v<Type, StreamKeyMessage>) {
            plaintext[0] = VoiceMessageKind::StreamKey;
            plaintext[1] = content.person.participantId;
            writeGeneration(plaintext, 2, content.person.joinGeneration);
            for (std::size_t index = 0; index < 4; ++index) plaintext[4 + index] = static_cast<unsigned char>(content.keyEpoch >> (24 - 8 * index));
            std::copy(content.wrappedKey.begin(), content.wrappedKey.end(), plaintext.begin() + 8);
        }
    }, message);
    return plaintext;
}

std::optional<ControlMessage> decodeControlMessage(const ChannelPlaintext& plaintext) {
    switch (plaintext[0]) {
        case VoiceMessageKind::Profile: {
            if (plaintext[1] > 1 || !isValidDeviceCount(plaintext[3])) return std::nullopt;
            auto name = readText(plaintext, 4, maximumNameBytes);
            if (!name) return std::nullopt;
            ProfileMessage profile{std::move(*name), plaintext[1] == 1, plaintext[2], plaintext[3], {}};
            std::copy_n(plaintext.begin() + 40, videoPublicKeyBytes, profile.videoPublicKey.begin());
            return profile;
        }
        case VoiceMessageKind::OwnDevice: {
            if (!isValidDeviceIndex(plaintext[2])) return std::nullopt;
            auto description = readText(plaintext, 3, maximumDeviceDescriptionBytes);
            if (!description) return std::nullopt;
            return OwnDeviceMessage{plaintext[1], plaintext[2], std::move(*description)};
        }
        case VoiceMessageKind::RosterEntry: {
            if (!isValidParticipantId(plaintext[1]) || plaintext[4] > 1 || !isValidDeviceCount(plaintext[6]) || plaintext[7] > 1) {
                return std::nullopt;
            }
            auto name = readText(plaintext, 8, maximumNameBytes);
            if (!name) return std::nullopt;
            RosterEntryMessage entry{plaintext[1], readGeneration(plaintext, 2),
                                     ProfileMessage{std::move(*name), plaintext[4] == 1, plaintext[5], plaintext[6], {}}, plaintext[7] == 1};
            std::copy_n(plaintext.begin() + 48, videoPublicKeyBytes, entry.profile.videoPublicKey.begin());
            return entry;
        }
        case VoiceMessageKind::RosterDevice: {
            if (!isValidParticipantId(plaintext[1]) || !isValidDeviceIndex(plaintext[3])) return std::nullopt;
            auto description = readText(plaintext, 4, maximumDeviceDescriptionBytes);
            if (!description) return std::nullopt;
            return RosterDeviceMessage{plaintext[1], OwnDeviceMessage{plaintext[2], plaintext[3], std::move(*description)}};
        }
        case VoiceMessageKind::RosterEnd: {
            const std::size_t count = plaintext[1];
            if (count > maximumRosterParticipants) return std::nullopt;
            RosterEndMessage message;
            for (std::size_t index = 0; index < count; ++index) {
                if (!isValidParticipantId(plaintext[2 + index])) return std::nullopt;
                message.participantIds.push_back(plaintext[2 + index]);
            }
            return message;
        }
        case VoiceMessageKind::ChooseMicrophone:
            if (!isValidParticipantId(plaintext[1]) ||
                (plaintext[5] != defaultMicrophoneChoice && !isValidDeviceIndex(plaintext[5]))) {
                return std::nullopt;
            }
            return ChooseMicrophoneMessage{plaintext[1], readGeneration(plaintext, 2), plaintext[4], plaintext[5]};
        case VoiceMessageKind::MicrophoneDemand:
            return MicrophoneDemandMessage{plaintext[1], plaintext[2]};
        case VoiceMessageKind::CameraState: {
            const std::size_t count = plaintext[2];
            if (plaintext[1] > 1 || count > maximumRosterParticipants - 1) return std::nullopt;
            CameraStateMessage message{plaintext[1] == 1, {}};
            for (std::size_t index = 0; index < count; ++index) {
                if (!isValidParticipantId(plaintext[3 + 3 * index])) return std::nullopt;
                message.allowedViewers.push_back({plaintext[3 + 3 * index], readGeneration(plaintext, 4 + 3 * index)});
            }
            return message;
        }
        case VoiceMessageKind::WatchCamera:
            if (plaintext[1] != noCameraWatched && !isValidParticipantId(plaintext[1])) return std::nullopt;
            return WatchCameraMessage{{plaintext[1], readGeneration(plaintext, 2)}};
        case VoiceMessageKind::VideoDemand:
            if (plaintext[1] > maximumRosterParticipants) return std::nullopt;
            return VideoDemandMessage{plaintext[1]};
        case VoiceMessageKind::KeyframeRequest:
            return KeyframeRequestMessage{};
        case VoiceMessageKind::StreamKey: {
            if (!isValidParticipantId(plaintext[1])) return std::nullopt;
            const std::uint32_t epoch = (std::uint32_t{plaintext[4]} << 24) | (std::uint32_t{plaintext[5]} << 16) |
                                        (std::uint32_t{plaintext[6]} << 8) | plaintext[7];
            StreamKeyMessage message{{plaintext[1], readGeneration(plaintext, 2)}, epoch, {}};
            std::copy_n(plaintext.begin() + 8, wrappedStreamKeyBytes, message.wrappedKey.begin());
            return message;
        }
        default:
            return std::nullopt;
    }
}
