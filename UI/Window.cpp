// SpeechLink - the program window, drawn directly with Xlib. SPDX-License-Identifier: GPL-3.0-or-later
#include "UI/Window.hpp"

#include "Functions/DebugLog.hpp"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <algorithm>
#include <array>
#include <clocale>
#include <cstdlib>
#include <poll.h>
#include <sodium.h>
#include <stdexcept>

struct AppWindow::XlibState {
    Display* display = nullptr;
    ::Window window = 0;
    Pixmap backBuffer = 0;
    GC graphicsContext = nullptr;
    XFontSet fontSet = nullptr;  // draws UTF-8, so names in any language show correctly
    XIM inputMethod = nullptr;
    XIC inputContext = nullptr;
    Atom deleteWindowMessage = 0;
    int width = 0, height = 0;
    std::array<unsigned long, static_cast<std::size_t>(UiColor::Count)> colorPixels{};
};

UserInput::~UserInput() { sodium_memzero(typedBytes.data(), typedBytes.size()); }

namespace {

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

unsigned long allocateColor(Display* display, unsigned short red, unsigned short green, unsigned short blue) {
    XColor color{};
    color.red = static_cast<unsigned short>(red * 257);
    color.green = static_cast<unsigned short>(green * 257);
    color.blue = static_cast<unsigned short>(blue * 257);
    if (!XAllocColor(display, DefaultColormap(display, DefaultScreen(display)), &color)) {
        return (red + green + blue) / 3 > 127 ? WhitePixel(display, DefaultScreen(display))
                                              : BlackPixel(display, DefaultScreen(display));
    }
    return color.pixel;
}

}  // namespace

AppWindow::AppWindow(int width, int height, const char* title) : xlib(std::make_unique<XlibState>()) {
    std::setlocale(LC_ALL, "");  // lets the input method deliver UTF-8 text
    XSetLocaleModifiers("");
    XSetErrorHandler(logXError);
    XSetIOErrorHandler(handleLostDisplay);
    xlib->display = XOpenDisplay(nullptr);
    if (xlib->display == nullptr) throw std::runtime_error("Cannot open the X display (is DISPLAY set?)");
    Display* display = xlib->display;
    xlib->width = width;
    xlib->height = height;

    const std::array<std::array<unsigned short, 3>, static_cast<std::size_t>(UiColor::Count)> palette{{
        {24, 26, 31},     // Background
        {34, 37, 44},     // Panel
        {64, 69, 80},     // Border
        {230, 232, 236},  // Text
        {150, 156, 168},  // DimText
        {64, 132, 230},   // Accent
        {255, 255, 255},  // AccentText
        {214, 72, 72},    // Danger
        {72, 186, 110},   // Positive
        {18, 20, 24},     // Field
        {90, 200, 120},   // Meter
    }};
    for (std::size_t index = 0; index < palette.size(); ++index) {
        xlib->colorPixels[index] = allocateColor(display, palette[index][0], palette[index][1], palette[index][2]);
    }
    try {
        createWindow(width, height, title);
    } catch (...) {
        releaseXResources();
        throw;
    }
    logDebug("Window opened ({}x{})", width, height);
}

void AppWindow::createWindow(int width, int height, const char* title) {
    Display* display = xlib->display;
    const int screen = DefaultScreen(display);

    xlib->window = XCreateSimpleWindow(display, RootWindow(display, screen), 0, 0, static_cast<unsigned>(width),
                                       static_cast<unsigned>(height), 0, 0, xlib->colorPixels[0]);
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

    char** missingCharsets = nullptr;
    int missingCharsetCount = 0;
    char* defaultText = nullptr;
    xlib->fontSet = XCreateFontSet(display, "-misc-fixed-medium-r-normal--14-*-*-*-*-*-*-*,-*-*-medium-r-normal--14-*,fixed",
                                   &missingCharsets, &missingCharsetCount, &defaultText);
    if (missingCharsets != nullptr) XFreeStringList(missingCharsets);
    if (xlib->fontSet == nullptr) throw std::runtime_error("No usable X core font found");
    xlib->graphicsContext = XCreateGC(display, xlib->window, 0, nullptr);
    xlib->backBuffer = XCreatePixmap(display, xlib->window, static_cast<unsigned>(width), static_cast<unsigned>(height),
                                     static_cast<unsigned>(DefaultDepth(display, screen)));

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
    if (xlib->inputContext != nullptr) XDestroyIC(xlib->inputContext);
    if (xlib->inputMethod != nullptr) XCloseIM(xlib->inputMethod);
    if (xlib->fontSet != nullptr) XFreeFontSet(display, xlib->fontSet);
    if (xlib->graphicsContext != nullptr) XFreeGC(display, xlib->graphicsContext);
    if (xlib->backBuffer != 0) XFreePixmap(display, xlib->backBuffer);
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
    fillRectangle({0, 0, xlib->width, xlib->height}, UiColor::Background);
}

void AppWindow::endFrame() {
    XCopyArea(xlib->display, xlib->backBuffer, xlib->window, xlib->graphicsContext, 0, 0,
              static_cast<unsigned>(xlib->width), static_cast<unsigned>(xlib->height), 0, 0);
    XFlush(xlib->display);
}

void AppWindow::fillRectangle(const ScreenRectangle& area, UiColor color) {
    XSetForeground(xlib->display, xlib->graphicsContext, xlib->colorPixels[static_cast<std::size_t>(color)]);
    XFillRectangle(xlib->display, xlib->backBuffer, xlib->graphicsContext, area.x, area.y,
                   static_cast<unsigned>(std::max(area.width, 0)), static_cast<unsigned>(std::max(area.height, 0)));
}

void AppWindow::outlineRectangle(const ScreenRectangle& area, UiColor color) {
    XSetForeground(xlib->display, xlib->graphicsContext, xlib->colorPixels[static_cast<std::size_t>(color)]);
    XDrawRectangle(xlib->display, xlib->backBuffer, xlib->graphicsContext, area.x, area.y,
                   static_cast<unsigned>(std::max(area.width - 1, 0)), static_cast<unsigned>(std::max(area.height - 1, 0)));
}

void AppWindow::drawText(int x, int baselineY, std::string_view text, UiColor color) {
    XSetForeground(xlib->display, xlib->graphicsContext, xlib->colorPixels[static_cast<std::size_t>(color)]);
    Xutf8DrawString(xlib->display, xlib->backBuffer, xlib->fontSet, xlib->graphicsContext, x, baselineY, text.data(),
                    static_cast<int>(text.size()));
}

int AppWindow::textWidth(std::string_view text) const {
    return Xutf8TextEscapement(xlib->fontSet, text.data(), static_cast<int>(text.size()));
}

int AppWindow::fontAscent() const { return -XExtentsOfFontSet(xlib->fontSet)->max_logical_extent.y; }
int AppWindow::lineHeight() const { return XExtentsOfFontSet(xlib->fontSet)->max_logical_extent.height + 4; }
