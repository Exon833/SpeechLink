// SpeechLink - drawing into the window's pixel buffer. SPDX-License-Identifier: GPL-3.0-or-later
//
// Everything is drawn by this program (rectangles, anti-aliased circles and text in the bundled
// JetBrains Mono font). Callers use layout units; State::scale turns them into screen pixels, and the
// font is rendered at the scaled size so text stays sharp. The platform backend shows the finished buffer.
#include "UI/WindowState.hpp"

#include "Video/VideoCodec.hpp"

#include <algorithm>
#include <array>
#include <sodium.h>

namespace {

constexpr float fontPixelsPerEm = 40.0f / 3.0f;  // JetBrains Mono is 600/1000 em wide: exactly 8 pixels per character

// 0xRRGGBB, in the order of UiColor.
constexpr std::array<std::uint32_t, static_cast<std::size_t>(UiColor::Count)> palette{
    0x181A1F,  // Background
    0x22252C,  // Panel
    0x404550,  // Border
    0xE6E8EC,  // Text
    0x969CA8,  // DimText
    0x4084E6,  // Accent
    0xFFFFFF,  // AccentText
    0xD64848,  // Danger
    0xF06E6E,  // DangerText: red text that stays readable (5.9:1) on the dark background
    0x48BA6E,  // Positive
    0x121418,  // Field
    0x5AC878,  // Meter
};

std::uint32_t colorValue(UiColor color) { return palette[static_cast<std::size_t>(color)]; }

}  // namespace

UserInput::~UserInput() { sodium_memzero(typedBytes.data(), typedBytes.size()); }

void AppWindow::State::resize(int newWidth, int newHeight) {
    width = newWidth;
    height = newHeight;
    pixels.assign(static_cast<std::size_t>(width) * static_cast<std::size_t>(height), palette[0]);
    clipTop = 0;
    clipBottom = height;
}

void AppWindow::State::setScale(float newScale) {
    if (font && newScale == scale) return;
    scale = newScale;
    font = std::make_unique<TrueTypeFont>(std::span<const unsigned char>(embeddedFontData, embeddedFontSize), fontPixelsPerEm * scale);
}

void AppWindow::State::blendPixel(int x, int y, std::uint32_t color, float coverage) {
    if (x < 0 || y < clipTop || x >= width || y >= clipBottom || coverage <= 0.0f) return;
    std::uint32_t& pixel = pixels[static_cast<std::size_t>(y) * static_cast<std::size_t>(width) + static_cast<std::size_t>(x)];
    if (coverage >= 1.0f) {
        pixel = color;
        return;
    }
    std::uint32_t mixed = 0;
    for (int shift = 0; shift <= 16; shift += 8) {
        const float under = static_cast<float>((pixel >> shift) & 0xFF), over = static_cast<float>((color >> shift) & 0xFF);
        mixed |= static_cast<std::uint32_t>(under + (over - under) * coverage + 0.5f) << shift;
    }
    pixel = mixed;
}

void AppWindow::beginFrame() { std::fill(state->pixels.begin(), state->pixels.end(), colorValue(UiColor::Background)); }

void AppWindow::fillRectangle(const ScreenRectangle& layoutArea, UiColor color) {
    const ScreenRectangle area = state->toScreen(layoutArea);
    const int left = std::max(area.x, 0), right = std::min(area.x + area.width, state->width);
    const int top = std::max(area.y, state->clipTop), bottom = std::min(area.y + area.height, state->clipBottom);
    for (int y = top; y < bottom; ++y) {
        const auto rowStart = state->pixels.begin() + static_cast<std::ptrdiff_t>(y) * state->width;
        std::fill(rowStart + left, rowStart + std::max(left, right), colorValue(color));
    }
}

void AppWindow::outlineRectangle(const ScreenRectangle& area, UiColor color) {
    fillRectangle({area.x, area.y, area.width, 1}, color);
    fillRectangle({area.x, area.y + area.height - 1, area.width, 1}, color);
    fillRectangle({area.x, area.y, 1, area.height}, color);
    fillRectangle({area.x + area.width - 1, area.y, 1, area.height}, color);
}

// Smooth circles and ellipses: each pixel's coverage comes from how far inside the edge its centre is.
void AppWindow::paintEllipse(const ScreenRectangle& layoutArea, UiColor color, bool outlineOnly) {
    const ScreenRectangle area = state->toScreen(layoutArea);
    const float radiusX = static_cast<float>(area.width) / 2, radiusY = static_cast<float>(area.height) / 2;
    if (radiusX <= 0 || radiusY <= 0) return;
    const float centerX = static_cast<float>(area.x) + radiusX, centerY = static_cast<float>(area.y) + radiusY;
    const float ringWidth = std::max(1.0f, state->scale);  // one layout unit, like the rectangle outlines
    for (int y = std::max(area.y, state->clipTop); y < std::min(area.y + area.height, state->clipBottom); ++y) {
        for (int x = area.x; x < area.x + area.width; ++x) {
            const float dx = (static_cast<float>(x) + 0.5f - centerX) / radiusX, dy = (static_cast<float>(y) + 0.5f - centerY) / radiusY;
            const float insideByPixels = (1.0f - std::sqrt(dx * dx + dy * dy)) * std::min(radiusX, radiusY);
            const float coverage = outlineOnly ? ringWidth / 2 + 0.5f - std::fabs(insideByPixels - ringWidth / 2)  // a ring along the edge
                                               : insideByPixels + 0.5f;
            state->blendPixel(x, y, colorValue(color), std::clamp(coverage, 0.0f, 1.0f));
        }
    }
}

void AppWindow::fillEllipse(const ScreenRectangle& area, UiColor color) { paintEllipse(area, color, false); }
void AppWindow::outlineEllipse(const ScreenRectangle& area, UiColor color) { paintEllipse(area, color, true); }

void AppWindow::drawText(int x, int baselineY, std::string_view text, UiColor color) {
    const int screenBaseline = state->screenY(baselineY);
    if (screenBaseline + state->font->descent() < state->clipTop || screenBaseline - state->font->ascent() >= state->clipBottom) return;
    float penX = static_cast<float>(x) * state->scale;
    std::size_t position = 0;
    char32_t codePoint = 0;
    while (nextCodePoint(text, position, codePoint)) {
        const GlyphBitmap& glyph = state->font->glyphFor(codePoint);
        const int originX = static_cast<int>(std::lround(penX)) + glyph.left, originY = screenBaseline - glyph.top;
        for (int row = 0; row < glyph.height; ++row) {
            for (int column = 0; column < glyph.width; ++column) {
                const std::uint8_t coverage = glyph.coverage[static_cast<std::size_t>(row * glyph.width + column)];
                if (coverage != 0) state->blendPixel(originX + column, originY + row, colorValue(color), static_cast<float>(coverage) / 255.0f);
            }
        }
        penX += state->font->advanceFor(codePoint);
    }
}

void AppWindow::drawImage(const ScreenRectangle& layoutArea, const RgbImage& image) {
    const ScreenRectangle area = state->toScreen(layoutArea);
    if (image.width <= 0 || image.height <= 0 || area.width <= 0 || area.height <= 0 ||
        image.pixels.size() < static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height)) {
        return;
    }
    // Largest size that fits, centred; each screen pixel takes the nearest picture pixel.
    const double scale = std::min(static_cast<double>(area.width) / image.width, static_cast<double>(area.height) / image.height);
    const int shownWidth = std::max(1, static_cast<int>(image.width * scale)), shownHeight = std::max(1, static_cast<int>(image.height * scale));
    const int left = area.x + (area.width - shownWidth) / 2, top = area.y + (area.height - shownHeight) / 2;
    for (int y = std::max(state->clipTop, top); y < std::min(top + shownHeight, state->clipBottom); ++y) {
        const int sourceY = (y - top) * image.height / shownHeight;
        for (int x = std::max(0, left); x < std::min(left + shownWidth, state->width); ++x) {
            const int sourceX = (x - left) * image.width / shownWidth;
            state->pixels[static_cast<std::size_t>(y) * static_cast<std::size_t>(state->width) + static_cast<std::size_t>(x)] =
                image.pixels[static_cast<std::size_t>(sourceY) * static_cast<std::size_t>(image.width) + static_cast<std::size_t>(sourceX)];
        }
    }
}

int AppWindow::textWidth(std::string_view text) const {
    float width = 0;
    std::size_t position = 0;
    char32_t codePoint = 0;
    while (nextCodePoint(text, position, codePoint)) width += state->font->advanceFor(codePoint);
    return static_cast<int>(std::lround(width / state->scale));
}

int AppWindow::fontAscent() const { return static_cast<int>(std::lround(static_cast<float>(state->font->ascent()) / state->scale)); }
int AppWindow::lineHeight() const {
    return static_cast<int>(std::lround(static_cast<float>(state->font->ascent() + state->font->descent()) / state->scale)) + 2;
}
