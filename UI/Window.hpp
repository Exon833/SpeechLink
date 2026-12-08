// SpeechLink - the program window: everything is drawn by this program into its own pixel buffer.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Drawing is shared (Window.cpp); showing the picture and reading input is per platform:
// WindowX11.cpp (Xlib) on Linux, WindowAndroid.cpp (ANativeWindow, touch, on-screen keyboard) on Android.
// Xlib headers stay inside WindowX11.cpp: they define macros such as None, Success and Bool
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

#ifdef __ANDROID__
constexpr bool windowUsesTouchScreen = true;  // taps instead of a mouse, an on-screen keyboard
#else
constexpr bool windowUsesTouchScreen = false;
#endif

// Which on-screen keyboard a focused text field needs (ignored with a real keyboard).
enum class TextInputKind { None, Text, Number, Password };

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
    int scrollSteps = 0;  // mouse wheel: negative = up, positive = down (touch screens scroll the page instead)
    bool tabPressed = false, enterPressed = false, closeRequested = false;
};

class AppWindow {
public:
    // Linux: a fixed window of this size. Android: the whole screen; width and height are ignored.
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

    // All coordinates above are layout units. A phone screen is scaled so layoutWidth units fill its
    // width (sharp: the font is rendered at the real size); on Linux one unit is one pixel.
    bool isPortrait() const;
    void setLayoutWidth(int layoutWidth);
    // Touch screens: a page taller than the screen scrolls by dragging. Linux windows have a fixed size.
    void setContentHeight(int layoutHeight);
    void setTextInput(TextInputKind kind);  // shows or hides the on-screen keyboard (touch screens)
    void setCallInProgress(bool inCall);    // Android: keeps the call (microphone, camera) running in the background

    struct State;  // defined in UI/WindowState.hpp, shared by the drawing code and the platform backends

private:
    void paintEllipse(const ScreenRectangle& area, UiColor color, bool outlineOnly);
    std::unique_ptr<State> state;
};
