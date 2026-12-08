// SpeechLink - the program window. SPDX-License-Identifier: GPL-3.0-or-later
//
// Everything is drawn by this program into its own pixel buffer (rectangles, anti-aliased circles and
// text in the bundled JetBrains Mono font), which is sent to the window once per frame. Xlib is only
// used for the window itself, keyboard and mouse input, and showing the finished picture.
#include "UI/Window.hpp"

#include "Functions/DebugLog.hpp"
#include "UI/FontRenderer.hpp"
#include "Video/VideoCodec.hpp"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <algorithm>
#include <array>
#include <bit>
#include <clocale>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <poll.h>
#include <sodium.h>
#include <stdexcept>
#include <vector>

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

// The default X error handlers print and call exit(), which would run static destructors while the
// call threads are still running. Ordinary errors are logged instead; losing the display ends the
// process at once (the other side notices the silence within seconds).
int logXError(Display* display, XErrorEvent* error) {
    char description[128] = {};
    XGetErrorText(display, error->error_code, description, sizeof description);
    logError("X error: {} (request {})", description, static_cast<int>(error->request_code));
    return 0;
}

int handleLostDisplay(Display*) {
    logError("Lost the connection to the display; exiting");
    std::_Exit(1);
}

}  // namespace

struct AppWindow::XlibState {
    Display* display = nullptr;
    ::Window window = 0;
    GC graphicsContext = nullptr;
    XImage* frameImage = nullptr;  // describes `pixels` to Xlib; does not own it
    XIM inputMethod = nullptr;
    XIC inputContext = nullptr;
    Atom deleteWindowMessage = 0;
    int width = 0, height = 0;
    std::vector<std::uint32_t> pixels;  // the next frame, one 0x00RRGGBB value per pixel
    std::unique_ptr<TrueTypeFont> font;

    // Mixes `color` into one pixel; coverage 0 leaves it, 1 replaces it.
    void blendPixel(int x, int y, std::uint32_t color, float coverage) {
        if (x < 0 || y < 0 || x >= width || y >= height || coverage <= 0.0f) return;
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
};

UserInput::~UserInput() { sodium_memzero(typedBytes.data(), typedBytes.size()); }

AppWindow::AppWindow(int width, int height, const char* title) : xlib(std::make_unique<XlibState>()) {
    std::setlocale(LC_ALL, "");  // lets the input method deliver UTF-8 text
    XSetLocaleModifiers("");
    XSetErrorHandler(logXError);
    XSetIOErrorHandler(handleLostDisplay);
    xlib->font = std::make_unique<TrueTypeFont>(std::span<const unsigned char>(embeddedFontData, embeddedFontSize), fontPixelsPerEm);
    xlib->display = XOpenDisplay(nullptr);
    if (xlib->display == nullptr) throw std::runtime_error("Cannot open the X display (is DISPLAY set?)");
    xlib->width = width;
    xlib->height = height;
    xlib->pixels.assign(static_cast<std::size_t>(width) * static_cast<std::size_t>(height), palette[0]);
    try {
        createWindow(width, height, title);
    } catch (...) {
        releaseXResources();
        throw;
    }
    logDebug("Window opened ({}x{}), font JetBrains Mono at {:.1f} px", width, height, fontPixelsPerEm);
}

void AppWindow::createWindow(int width, int height, const char* title) {
    Display* display = xlib->display;
    const int screen = DefaultScreen(display);
    Visual* visual = DefaultVisual(display, screen);
    const int depth = DefaultDepth(display, screen);
    // The pixel buffer is 0x00RRGGBB, which is what 24-bit true-colour displays (practically all of them) use.
    if (visual->c_class != TrueColor || (depth != 24 && depth != 32) || visual->red_mask != 0xFF0000 ||
        visual->green_mask != 0x00FF00 || visual->blue_mask != 0x0000FF) {
        throw std::runtime_error("SpeechLink needs a 24-bit true-colour display");
    }
    xlib->window = XCreateSimpleWindow(display, RootWindow(display, screen), 0, 0, static_cast<unsigned>(width),
                                       static_cast<unsigned>(height), 0, 0, palette[0]);
    XStoreName(display, xlib->window, title);
    XClassHint classHint{const_cast<char*>("speechlink"), const_cast<char*>("SpeechLink")};
    XSetClassHint(display, xlib->window, &classHint);
    if (XSizeHints* sizeHints = XAllocSizeHints(); sizeHints != nullptr) {
        sizeHints->flags = PMinSize | PMaxSize;
        sizeHints->min_width = sizeHints->max_width = width;
        sizeHints->min_height = sizeHints->max_height = height;
        XSetWMNormalHints(display, xlib->window, sizeHints);
        XFree(sizeHints);
    }
    xlib->deleteWindowMessage = XInternAtom(display, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(display, xlib->window, &xlib->deleteWindowMessage, 1);
    XSelectInput(display, xlib->window, ExposureMask | KeyPressMask | ButtonPressMask | PointerMotionMask | FocusChangeMask);
    xlib->graphicsContext = XCreateGC(display, xlib->window, 0, nullptr);
    XSetGraphicsExposures(display, xlib->graphicsContext, False);  // no NoExpose events waking the loop
    xlib->frameImage = XCreateImage(display, visual, static_cast<unsigned>(depth), ZPixmap, 0,
                                    reinterpret_cast<char*>(xlib->pixels.data()), static_cast<unsigned>(width),
                                    static_cast<unsigned>(height), 32, width * 4);
    if (xlib->frameImage == nullptr) throw std::runtime_error("Cannot create the window's frame image");
    // The buffer is in this computer's byte order; Xlib converts if the display server uses the other one.
    xlib->frameImage->byte_order = std::endian::native == std::endian::little ? LSBFirst : MSBFirst;

    xlib->inputMethod = XOpenIM(display, nullptr, nullptr, nullptr);
    if (xlib->inputMethod != nullptr) {
        xlib->inputContext = XCreateIC(xlib->inputMethod, XNInputStyle, XIMPreeditNothing | XIMStatusNothing,
                                       XNClientWindow, xlib->window, XNFocusWindow, xlib->window, nullptr);
    }
    if (xlib->inputContext == nullptr) logWarning("No X input method: only plain ASCII typing is available");
    XMapWindow(display, xlib->window);
    XFlush(display);
}

AppWindow::~AppWindow() { releaseXResources(); }

void AppWindow::releaseXResources() {
    Display* display = xlib->display;
    if (display == nullptr) return;
    if (xlib->frameImage != nullptr) {
        xlib->frameImage->data = nullptr;  // the pixel buffer belongs to XlibState, not to the image
        XDestroyImage(xlib->frameImage);
        xlib->frameImage = nullptr;
    }
    if (xlib->inputContext != nullptr) XDestroyIC(xlib->inputContext);
    if (xlib->inputMethod != nullptr) XCloseIM(xlib->inputMethod);
    if (xlib->graphicsContext != nullptr) XFreeGC(display, xlib->graphicsContext);
    if (xlib->window != 0) XDestroyWindow(display, xlib->window);
    XCloseDisplay(display);
    xlib->display = nullptr;
}

void AppWindow::waitForInput(int timeoutMilliseconds, UserInput& input) {
    Display* display = xlib->display;
    if (XPending(display) == 0) {
        pollfd waitEntry{ConnectionNumber(display), POLLIN, 0};
        poll(&waitEntry, 1, timeoutMilliseconds);
    }
    while (XPending(display) > 0) {
        XEvent event{};
        XNextEvent(display, &event);
        if (XFilterEvent(&event, None)) continue;  // consumed by the input method (compose keys etc.)
        switch (event.type) {
            case ClientMessage:
                if (static_cast<Atom>(event.xclient.data.l[0]) == xlib->deleteWindowMessage) input.closeRequested = true;
                break;
            case MotionNotify:
                input.mouseX = event.xmotion.x;
                input.mouseY = event.xmotion.y;
                break;
            case ButtonPress:
                if (event.xbutton.button == Button1) {
                    input.mouseClicked = true;
                    input.mouseX = event.xbutton.x;
                    input.mouseY = event.xbutton.y;
                } else if (event.xbutton.button == Button4) {
                    --input.scrollSteps;  // wheel up
                } else if (event.xbutton.button == Button5) {
                    ++input.scrollSteps;  // wheel down
                }
                break;
            case FocusIn:
                if (xlib->inputContext != nullptr) XSetICFocus(xlib->inputContext);
                break;
            case FocusOut:
                if (xlib->inputContext != nullptr) XUnsetICFocus(xlib->inputContext);
                break;
            case KeyPress: {
                char text[64] = {};
                KeySym keySymbol = NoSymbol;
                int textLength = 0;
                if (xlib->inputContext != nullptr) {
                    Status lookupStatus = 0;
                    textLength = Xutf8LookupString(xlib->inputContext, &event.xkey, text, sizeof text - 1, &keySymbol,
                                                   &lookupStatus);
                    if (lookupStatus == XBufferOverflow) textLength = 0;
                } else {
                    textLength = XLookupString(&event.xkey, text, sizeof text - 1, &keySymbol, nullptr);
                    if (textLength > 0 && static_cast<unsigned char>(text[0]) >= 0x80) textLength = 0;  // Latin-1, not UTF-8
                }
                if (keySymbol == XK_BackSpace) {
                    ++input.backspaceCount;
                } else if (keySymbol == XK_Tab || keySymbol == XK_ISO_Left_Tab) {
                    input.tabPressed = true;
                } else if (keySymbol == XK_Return || keySymbol == XK_KP_Enter) {
                    input.enterPressed = true;
                } else if (textLength > 0 && static_cast<unsigned char>(text[0]) >= 0x20 && text[0] != 0x7F &&
                           input.typedLength + static_cast<std::size_t>(textLength) <= input.typedBytes.size()) {
                    std::copy_n(text, textLength, input.typedBytes.begin() + static_cast<std::ptrdiff_t>(input.typedLength));
                    input.typedLength += static_cast<std::size_t>(textLength);  // printable only
                }
                // The key event buffer held typed password characters: wipe it.
                volatile char* wipe = text;
                for (std::size_t index = 0; index < sizeof text; ++index) wipe[index] = 0;
                break;
            }
            default:
                break;
        }
    }
    if (input.mouseX < 0) {  // no motion this frame: keep the last known pointer position
        ::Window rootWindow, childWindow;
        int rootX, rootY;
        unsigned int buttonMask;
        XQueryPointer(display, xlib->window, &rootWindow, &childWindow, &rootX, &rootY, &input.mouseX, &input.mouseY, &buttonMask);
    }
}

void AppWindow::beginFrame() {
    std::fill(xlib->pixels.begin(), xlib->pixels.end(), palette[static_cast<std::size_t>(UiColor::Background)]);
}

void AppWindow::endFrame() {
    XPutImage(xlib->display, xlib->window, xlib->graphicsContext, xlib->frameImage, 0, 0, 0, 0,
              static_cast<unsigned>(xlib->width), static_cast<unsigned>(xlib->height));
    XFlush(xlib->display);
}

void AppWindow::fillRectangle(const ScreenRectangle& area, UiColor color) {
    const int left = std::max(area.x, 0), right = std::min(area.x + area.width, xlib->width);
    const int top = std::max(area.y, 0), bottom = std::min(area.y + area.height, xlib->height);
    const std::uint32_t value = palette[static_cast<std::size_t>(color)];
    for (int y = top; y < bottom; ++y) {
        const auto rowStart = xlib->pixels.begin() + static_cast<std::ptrdiff_t>(y) * xlib->width;
        std::fill(rowStart + left, rowStart + std::max(left, right), value);
    }
}

void AppWindow::outlineRectangle(const ScreenRectangle& area, UiColor color) {
    fillRectangle({area.x, area.y, area.width, 1}, color);
    fillRectangle({area.x, area.y + area.height - 1, area.width, 1}, color);
    fillRectangle({area.x, area.y, 1, area.height}, color);
    fillRectangle({area.x + area.width - 1, area.y, 1, area.height}, color);
}

// Smooth circles and ellipses: each pixel's coverage comes from how far inside the edge its centre is.
void AppWindow::paintEllipse(const ScreenRectangle& area, UiColor color, bool outlineOnly) {
    const float radiusX = static_cast<float>(area.width) / 2, radiusY = static_cast<float>(area.height) / 2;
    if (radiusX <= 0 || radiusY <= 0) return;
    const float centerX = static_cast<float>(area.x) + radiusX, centerY = static_cast<float>(area.y) + radiusY;
    for (int y = area.y; y < area.y + area.height; ++y) {
        for (int x = area.x; x < area.x + area.width; ++x) {
            const float dx = (static_cast<float>(x) + 0.5f - centerX) / radiusX, dy = (static_cast<float>(y) + 0.5f - centerY) / radiusY;
            const float insideByPixels = (1.0f - std::sqrt(dx * dx + dy * dy)) * std::min(radiusX, radiusY);
            const float coverage = outlineOnly ? 1.0f - std::fabs(insideByPixels - 0.5f)  // a 1 px ring along the edge
                                               : insideByPixels + 0.5f;
            xlib->blendPixel(x, y, palette[static_cast<std::size_t>(color)], std::clamp(coverage, 0.0f, 1.0f));
        }
    }
}

void AppWindow::fillEllipse(const ScreenRectangle& area, UiColor color) { paintEllipse(area, color, false); }
void AppWindow::outlineEllipse(const ScreenRectangle& area, UiColor color) { paintEllipse(area, color, true); }

void AppWindow::drawText(int x, int baselineY, std::string_view text, UiColor color) {
    const std::uint32_t value = palette[static_cast<std::size_t>(color)];
    float penX = static_cast<float>(x);
    std::size_t position = 0;
    char32_t codePoint = 0;
    while (nextCodePoint(text, position, codePoint)) {
        const GlyphBitmap& glyph = xlib->font->glyphFor(codePoint);
        const int originX = static_cast<int>(std::lround(penX)) + glyph.left, originY = baselineY - glyph.top;
        for (int row = 0; row < glyph.height; ++row) {
            for (int column = 0; column < glyph.width; ++column) {
                const std::uint8_t coverage = glyph.coverage[static_cast<std::size_t>(row * glyph.width + column)];
                if (coverage != 0) xlib->blendPixel(originX + column, originY + row, value, static_cast<float>(coverage) / 255.0f);
            }
        }
        penX += xlib->font->advanceFor(codePoint);
    }
}

void AppWindow::drawImage(const ScreenRectangle& area, const RgbImage& image) {
    if (image.width <= 0 || image.height <= 0 || area.width <= 0 || area.height <= 0 ||
        image.pixels.size() < static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height)) {
        return;
    }
    // Largest size that fits, centred; each window pixel takes the nearest picture pixel.
    const double scale = std::min(static_cast<double>(area.width) / image.width, static_cast<double>(area.height) / image.height);
    const int shownWidth = std::max(1, static_cast<int>(image.width * scale)), shownHeight = std::max(1, static_cast<int>(image.height * scale));
    const int left = area.x + (area.width - shownWidth) / 2, top = area.y + (area.height - shownHeight) / 2;
    for (int y = std::max(0, top); y < std::min(top + shownHeight, xlib->height); ++y) {
        const int sourceY = (y - top) * image.height / shownHeight;
        for (int x = std::max(0, left); x < std::min(left + shownWidth, xlib->width); ++x) {
            const int sourceX = (x - left) * image.width / shownWidth;
            xlib->pixels[static_cast<std::size_t>(y) * static_cast<std::size_t>(xlib->width) + static_cast<std::size_t>(x)] =
                image.pixels[static_cast<std::size_t>(sourceY) * static_cast<std::size_t>(image.width) + static_cast<std::size_t>(sourceX)];
        }
    }
}

int AppWindow::textWidth(std::string_view text) const {
    float width = 0;
    std::size_t position = 0;
    char32_t codePoint = 0;
    while (nextCodePoint(text, position, codePoint)) width += xlib->font->advanceFor(codePoint);
    return static_cast<int>(std::lround(width));
}

int AppWindow::fontAscent() const { return xlib->font->ascent(); }
int AppWindow::lineHeight() const { return xlib->font->ascent() + xlib->font->descent() + 2; }
