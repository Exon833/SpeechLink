// SpeechLink - immediate-mode widgets: each frame the program simply draws every widget again,
// and a widget function returns true when it was clicked. No widget objects, no callbacks.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "Functions/SecureMemory.hpp"
#include "UI/Window.hpp"

#include <string>
#include <string_view>

// Text typed into a field. Kept in locked, wiped memory because one of the fields is the password.
class TextFieldText {
public:
    static constexpr std::size_t capacityBytes = 256;
    explicit TextFieldText(std::string_view initialText = {});
    void append(std::string_view utf8Text);  // text that does not fit is refused and overflowed() becomes true
    void removeLastCharacter();               // removes a whole UTF-8 character
    void clear();
    bool overflowed() const { return refusedInput; }  // cleared by clear() and removeLastCharacter()
    std::string_view view() const;
    std::size_t characterCount() const;
    SecureBuffer secureCopy() const;  // exact length, for handing the password over

private:
    SecureBuffer storage{capacityBytes};
    std::size_t lengthBytes = 0;
    bool refusedInput = false;
};

struct UiFrame {
    AppWindow& window;
    const UserInput& input;
    int& focusedFieldId;
};

bool drawButton(UiFrame& frame, const ScreenRectangle& area, std::string_view label, bool enabled, UiColor fillColor);
bool drawRadioOption(UiFrame& frame, const ScreenRectangle& area, std::string_view label, bool selected, bool enabled);
bool drawCheckbox(UiFrame& frame, const ScreenRectangle& area, std::string_view label, bool checked, bool enabled);
// Shortens text with "..." (never splitting a UTF-8 character) until it fits maximumWidth pixels.
std::string fitText(AppWindow& window, std::string_view text, int maximumWidth);
// Draws a caption above the box; when focused and enabled, applies this frame's typing to the text.
void drawTextField(UiFrame& frame, int fieldId, const ScreenRectangle& area, std::string_view caption,
                   TextFieldText& text, bool masked, bool enabled);
void drawLevelMeter(AppWindow& window, const ScreenRectangle& area, float rootMeanSquareLevel);
// Word-wraps text into maximumWidth pixels and returns the y position below the last line.
int drawWrappedText(AppWindow& window, int x, int topY, int maximumWidth, std::string_view text, UiColor color);
