// SpeechLink - turning text from the on-screen keyboard into input events. Plain C++ with no Android
// headers, so the self-test checks it on Linux too. SPDX-License-Identifier: GPL-3.0-or-later
#include "Android/AndroidPlatform.hpp"

#include <algorithm>

namespace AndroidPlatform {

std::size_t textToInputEvents(std::span<const char> utf8, std::span<InputEvent> destination) {
    std::size_t written = 0, position = 0;
    while (position < utf8.size() && written < destination.size()) {
        InputEvent& event = destination[written];
        event = {};
        event.kind = InputEvent::Kind::Text;
        while (position < utf8.size()) {
            const auto lead = static_cast<unsigned char>(utf8[position]);
            const std::size_t length = lead < 0x80 ? 1 : (lead >= 0xC2 && lead < 0xE0) ? 2 : (lead >= 0xE0 && lead < 0xF0) ? 3
                                       : (lead >= 0xF0 && lead < 0xF5) ? 4 : 0;
            if (length > 1 && position + length > utf8.size()) {  // a character cut off at the end is dropped
                position = utf8.size();
                break;
            }
            const auto continuationsValid = [&] {
                for (std::size_t index = 1; index < length; ++index) {
                    if ((static_cast<unsigned char>(utf8[position + index]) & 0xC0) != 0x80) return false;
                }
                return true;
            };
            // Control characters, stray continuation bytes and broken sequences never reach a text field.
            if (length == 0 || lead < 0x20 || lead == 0x7F || !continuationsValid()) {
                ++position;
                continue;
            }
            if (event.textLength + length > event.text.size()) break;  // continues in the next event
            std::copy_n(utf8.begin() + static_cast<std::ptrdiff_t>(position), length, event.text.begin() + event.textLength);
            event.textLength = static_cast<std::uint8_t>(event.textLength + length);
            position += length;
        }
        if (event.textLength > 0) ++written;
    }
    return written;
}

}  // namespace AndroidPlatform
