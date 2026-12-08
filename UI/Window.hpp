// SpeechLink - the program window: Xlib for the window and input, everything else drawn by this program.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Xlib headers stay inside Window.cpp: they define macros such as None, Success and Bool
// that would break ordinary C++ code elsewhere.
#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <string_view>

struct RgbImage;

struct ScreenRectangle {
    int x = 0, y = 0, width = 0, height = 0;
    bool contains(int pointX, int pointY) const {
        return pointX >= x && pointX < x + width && pointY >= y && pointY < y + height;
    }
};

enum class UiColor { Background, Panel, Border, Text, DimText, Accent, AccentText, Danger, DangerText, Positive, Field, Meter, Count };

// Everything the user did since the previous frame. Typed text can be password characters, so it
// lives in a fixed buffer (never reallocated, so no stray copies) that is wiped when the frame is done.
struct UserInput {
    UserInput() = default;
    ~UserInput();
    UserInput(const UserInput&) = delete;
    UserInput& operator=(const UserInput&) = delete;
    std::string_view typedText() const { return {typedBytes.data(), typedLength}; }  // UTF-8

    int mouseX = -1, mouseY = -1;
    bool mouseClicked = false;
    std::array<char, 256> typedBytes{};
    std::size_t typedLength = 0;
    int backspaceCount = 0;
    int scrollSteps = 0;  // mouse wheel: negative = up, positive = down
    bool tabPressed = false, enterPressed = false, closeRequested = false;
};

class AppWindow {
public:
    AppWindow(int width, int height, const char* title);  // throws std::runtime_error without a display
    ~AppWindow();
    AppWindow(const AppWindow&) = delete;
    AppWindow& operator=(const AppWindow&) = delete;

    // Waits up to timeoutMilliseconds for something to happen, then fills in all input since the last call.
    void waitForInput(int timeoutMilliseconds, UserInput& input);
    void beginFrame();  // clears the off-screen buffer
    void endFrame();    // shows the off-screen buffer at once (no flicker)

    void fillRectangle(const ScreenRectangle& area, UiColor color);
    void outlineRectangle(const ScreenRectangle& area, UiColor color);
    void fillEllipse(const ScreenRectangle& area, UiColor color);  // the ellipse inside the area
    void outlineEllipse(const ScreenRectangle& area, UiColor color);
    void drawText(int x, int baselineY, std::string_view text, UiColor color);
    // Draws a picture scaled to fit the area, keeping its proportions (bars fill the rest).
    void drawImage(const ScreenRectangle& area, const RgbImage& image);
    int textWidth(std::string_view text) const;
    int fontAscent() const;
    int lineHeight() const;

private:
    struct XlibState;
    void createWindow(int width, int height, const char* title);
    void paintEllipse(const ScreenRectangle& area, UiColor color, bool outlineOnly);
    void releaseXResources();
    std::unique_ptr<XlibState> xlib;
};
