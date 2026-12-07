// SpeechLink - immediate-mode widgets. SPDX-License-Identifier: GPL-3.0-or-later
#include "UI/Widgets.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string>

namespace {

bool isUtf8ContinuationByte(unsigned char byte) { return (byte & 0xC0) == 0x80; }

int verticallyCenteredBaseline(AppWindow& window, const ScreenRectangle& area) {
    return area.y + (area.height + window.fontAscent()) / 2 - 1;
}

}  // namespace

// ---------------- TextFieldText ----------------

TextFieldText::TextFieldText(std::string_view initialText) { append(initialText); }

void TextFieldText::append(std::string_view utf8Text) {
    if (lengthBytes + utf8Text.size() > capacityBytes) {
        refusedInput = !utf8Text.empty();
        return;
    }
    std::memcpy(storage.data() + lengthBytes, utf8Text.data(), utf8Text.size());
    lengthBytes += utf8Text.size();
}

void TextFieldText::removeLastCharacter() {
    refusedInput = false;
    while (lengthBytes > 0) {
        const unsigned char removed = storage.data()[--lengthBytes];
        storage.data()[lengthBytes] = 0;
        if (!isUtf8ContinuationByte(removed)) break;
    }
}

void TextFieldText::clear() {
    storage.wipe();
    lengthBytes = 0;
    refusedInput = false;
}

std::string_view TextFieldText::view() const {
    return {reinterpret_cast<const char*>(storage.data()), lengthBytes};
}

std::size_t TextFieldText::characterCount() const {
    return static_cast<std::size_t>(std::count_if(storage.data(), storage.data() + lengthBytes,
                                                  [](unsigned char byte) { return !isUtf8ContinuationByte(byte); }));
}

SecureBuffer TextFieldText::secureCopy() const {
    SecureBuffer copy(lengthBytes);
    if (lengthBytes > 0) std::memcpy(copy.data(), storage.data(), lengthBytes);
    return copy;
}

// ---------------- Widgets ----------------

std::string fitText(AppWindow& window, std::string_view text, int maximumWidth) {
    if (window.textWidth(text) <= maximumWidth) return std::string(text);
    std::string shortened(text);
    while (!shortened.empty() && window.textWidth(shortened + "...") > maximumWidth) {
        // Remove one whole UTF-8 character: its continuation bytes, then its first byte.
        while (!shortened.empty() && isUtf8ContinuationByte(static_cast<unsigned char>(shortened.back()))) shortened.pop_back();
        if (!shortened.empty()) shortened.pop_back();
    }
    return shortened + "...";
}

bool drawCheckbox(UiFrame& frame, const ScreenRectangle& area, std::string_view label, bool checked, bool enabled) {
    const ScreenRectangle box{area.x, area.y + (area.height - 14) / 2, 14, 14};
    frame.window.fillRectangle(box, UiColor::Field);
    frame.window.outlineRectangle(box, enabled ? UiColor::Text : UiColor::Border);
    if (checked) frame.window.fillRectangle({box.x + 3, box.y + 3, 8, 8}, enabled ? UiColor::Positive : UiColor::DimText);
    frame.window.drawText(area.x + 22, verticallyCenteredBaseline(frame.window, area), label,
                          enabled ? UiColor::Text : UiColor::DimText);
    return enabled && frame.input.mouseClicked && area.contains(frame.input.mouseX, frame.input.mouseY);
}

bool drawButton(UiFrame& frame, const ScreenRectangle& area, std::string_view fullLabel, bool enabled, UiColor fillColor) {
    const bool hovered = enabled && area.contains(frame.input.mouseX, frame.input.mouseY);
    const std::string label = fitText(frame.window, fullLabel, area.width - 12);
    frame.window.fillRectangle(area, enabled ? fillColor : UiColor::Panel);
    frame.window.outlineRectangle(area, hovered ? UiColor::Text : UiColor::Border);
    const int labelX = area.x + (area.width - frame.window.textWidth(label)) / 2;
    frame.window.drawText(labelX, verticallyCenteredBaseline(frame.window, area), label,
                          enabled ? UiColor::AccentText : UiColor::DimText);
    return hovered && frame.input.mouseClicked;
}

bool drawRadioOption(UiFrame& frame, const ScreenRectangle& area, std::string_view label, bool selected, bool enabled) {
    const ScreenRectangle circle{area.x, area.y + (area.height - 14) / 2, 14, 14};
    frame.window.fillRectangle(circle, UiColor::Field);
    frame.window.outlineRectangle(circle, enabled ? UiColor::Text : UiColor::Border);
    if (selected) frame.window.fillRectangle({circle.x + 4, circle.y + 4, 6, 6}, enabled ? UiColor::Accent : UiColor::DimText);
    frame.window.drawText(area.x + 22, verticallyCenteredBaseline(frame.window, area), label,
                          enabled ? UiColor::Text : UiColor::DimText);
    return enabled && frame.input.mouseClicked && area.contains(frame.input.mouseX, frame.input.mouseY);
}

void drawTextField(UiFrame& frame, int fieldId, const ScreenRectangle& area, std::string_view caption,
                   TextFieldText& text, bool masked, bool enabled) {
    if (enabled && frame.input.mouseClicked && area.contains(frame.input.mouseX, frame.input.mouseY)) {
        frame.focusedFieldId = fieldId;
    }
    const bool focused = enabled && frame.focusedFieldId == fieldId;
    if (focused) {
        for (int count = 0; count < frame.input.backspaceCount; ++count) text.removeLastCharacter();
        text.append(frame.input.typedText());
    }
    frame.window.drawText(area.x, area.y - 5, caption, UiColor::DimText);
    frame.window.fillRectangle(area, enabled ? UiColor::Field : UiColor::Panel);
    frame.window.outlineRectangle(area, focused ? UiColor::Accent : UiColor::Border);

    // The password is shown as one '*' per character; it is never drawn or copied as text.
    std::string shown = masked ? std::string(text.characterCount(), '*') : std::string(text.view());
    if (focused) shown += '_';
    const int availableWidth = area.width - 12;
    while (!shown.empty() && frame.window.textWidth(shown) > availableWidth) shown.erase(0, 1);  // show the end
    frame.window.drawText(area.x + 6, verticallyCenteredBaseline(frame.window, area), shown,
                          enabled ? UiColor::Text : UiColor::DimText);
}

void drawLevelMeter(AppWindow& window, const ScreenRectangle& area, float rootMeanSquareLevel) {
    // -60 dB .. 0 dB mapped to the full width, which matches how loud speech feels.
    const float decibels = 20.0f * std::log10(std::max(rootMeanSquareLevel, 1e-6f));
    const float fraction = std::clamp((decibels + 60.0f) / 60.0f, 0.0f, 1.0f);
    window.fillRectangle(area, UiColor::Field);
    window.fillRectangle({area.x + 1, area.y + 1, static_cast<int>(static_cast<float>(area.width - 2) * fraction), area.height - 2},
                         fraction > 0.92f ? UiColor::Danger : UiColor::Meter);
    window.outlineRectangle(area, UiColor::Border);
}

int drawWrappedText(AppWindow& window, int x, int topY, int maximumWidth, std::string_view text, UiColor color) {
    int baselineY = topY + window.fontAscent();
    std::string line;
    std::size_t position = 0;
    while (position <= text.size()) {
        std::size_t wordEnd = text.find(' ', position);
        if (wordEnd == std::string_view::npos) wordEnd = text.size();
        const std::string_view word = text.substr(position, wordEnd - position);
        const std::string candidate = line.empty() ? std::string(word) : line + ' ' + std::string(word);
        if (!line.empty() && window.textWidth(candidate) > maximumWidth) {
            window.drawText(x, baselineY, line, color);
            baselineY += window.lineHeight();
            line = std::string(word);
        } else {
            line = candidate;
        }
        position = wordEnd + 1;
    }
    if (!line.empty()) {
        window.drawText(x, baselineY, line, color);
        baselineY += window.lineHeight();
    }
    return baselineY - window.fontAscent();
}
