// SpeechLink - the window's pixel buffer and scaling, shared by the drawing code (Window.cpp) and the
// platform backends (WindowX11.cpp, WindowAndroid.cpp). Not used anywhere else.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "UI/FontRenderer.hpp"
#include "UI/Window.hpp"

#include <cmath>
#include <cstdint>
#include <memory>
#include <vector>

struct AppWindow::State {
    struct Platform;  // the backend's own data, defined in its .cpp file
    std::unique_ptr<Platform> platform;

    int width = 0, height = 0;           // the pixel buffer, in screen pixels
    std::vector<std::uint32_t> pixels;   // the next frame, one 0x00RRGGBB value per pixel
    std::unique_ptr<TrueTypeFont> font;  // made for the current scale
    float scale = 1.0f;                  // screen pixels per layout unit
    int originY = 0;                     // screen row of layout row scrollY (below the status bar)
    float scrollY = 0.0f;                // layout rows scrolled off the top of the screen
    int clipTop = 0, clipBottom = 0;     // only these screen rows are drawn (status bar and keyboard stay clear)

    ~State();  // in the backend's .cpp file, where Platform is complete
    void resize(int newWidth, int newHeight);  // also resets the clip area to the whole buffer
    void setScale(float newScale);             // remakes the font when the scale changes
    int screenX(int layoutX) const { return static_cast<int>(std::lround(static_cast<float>(layoutX) * scale)); }
    int screenY(int layoutY) const {
        return originY + static_cast<int>(std::lround((static_cast<float>(layoutY) - scrollY) * scale));
    }
    ScreenRectangle toScreen(const ScreenRectangle& area) const {
        const int left = screenX(area.x), top = screenY(area.y);
        return {left, top, screenX(area.x + area.width) - left, screenY(area.y + area.height) - top};
    }
    // Mixes `color` into one pixel; coverage 0 leaves it, 1 replaces it.
    void blendPixel(int x, int y, std::uint32_t color, float coverage);
};
