// SpeechLink - the Linux window: Xlib for the window itself, keyboard and mouse input, and showing the
// finished picture. SPDX-License-Identifier: GPL-3.0-or-later
#include "UI/WindowState.hpp"

#include "Functions/DebugLog.hpp"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <algorithm>
#include <bit>
#include <clocale>
#include <cstdlib>
#include <poll.h>
#include <stdexcept>

struct AppWindow::State::Platform {
    Display* display = nullptr;
    ::Window window = 0;
    GC graphicsContext = nullptr;
    XImage* frameImage = nullptr;  // describes State::pixels to Xlib; does not own it
    XIM inputMethod = nullptr;
    XIC inputContext = nullptr;
    Atom deleteWindowMessage = 0;
};

namespace {

// The default X error handlers print and call exit(), which would run static destructors while the
// call threads are still running. Ordinary errors are logged instead; losing the display ends the
// process at once (the other side notices the silence within seconds).
int logXError(Display* display, XErrorEvent* error) {
    char description[128] = {};
    XGetErrorText(display, error->error_code, description, sizeof description);
    logError("X error: {} (request {})", std::string_view(description), static_cast<int>(error->request_code));
    return 0;
}

int handleLostDisplay(Display*) {
    logError("Lost the connection to the display; exiting");
    std::_Exit(1);
}

void createWindow(AppWindow::State& state, const char* title) {
    AppWindow::State::Platform& x11 = *state.platform;
    Display* display = x11.display;
    const int screen = DefaultScreen(display);
    Visual* visual = DefaultVisual(display, screen);
    const int depth = DefaultDepth(display, screen);
    // The pixel buffer is 0x00RRGGBB, which is what 24-bit true-colour displays (practically all of them) use.
    if (visual->c_class != TrueColor || (depth != 24 && depth != 32) || visual->red_mask != 0xFF0000 ||
        visual->green_mask != 0x00FF00 || visual->blue_mask != 0x0000FF) {
        throw std::runtime_error("SpeechLink needs a 24-bit true-colour display");
    }
    const auto width = static_cast<unsigned>(state.width), height = static_cast<unsigned>(state.height);
    x11.window = XCreateSimpleWindow(display, RootWindow(display, screen), 0, 0, width, height, 0, 0, state.pixels.front());
    XStoreName(display, x11.window, title);
    XClassHint classHint{const_cast<char*>("speechlink"), const_cast<char*>("SpeechLink")};
    XSetClassHint(display, x11.window, &classHint);
    if (XSizeHints* sizeHints = XAllocSizeHints(); sizeHints != nullptr) {
        sizeHints->flags = PMinSize | PMaxSize;
        sizeHints->min_width = sizeHints->max_width = state.width;
        sizeHints->min_height = sizeHints->max_height = state.height;
        XSetWMNormalHints(display, x11.window, sizeHints);
        XFree(sizeHints);
    }
    x11.deleteWindowMessage = XInternAtom(display, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(display, x11.window, &x11.deleteWindowMessage, 1);
    XSelectInput(display, x11.window, ExposureMask | KeyPressMask | ButtonPressMask | PointerMotionMask | FocusChangeMask);
    x11.graphicsContext = XCreateGC(display, x11.window, 0, nullptr);
    XSetGraphicsExposures(display, x11.graphicsContext, False);  // no NoExpose events waking the loop
    x11.frameImage = XCreateImage(display, visual, static_cast<unsigned>(depth), ZPixmap, 0, reinterpret_cast<char*>(state.pixels.data()),
                                  width, height, 32, state.width * 4);
    if (x11.frameImage == nullptr) throw std::runtime_error("Cannot create the window's frame image");
    // The buffer is in this computer's byte order; Xlib converts if the display server uses the other one.
    x11.frameImage->byte_order = std::endian::native == std::endian::little ? LSBFirst : MSBFirst;

    x11.inputMethod = XOpenIM(display, nullptr, nullptr, nullptr);
    if (x11.inputMethod != nullptr) {
        x11.inputContext = XCreateIC(x11.inputMethod, XNInputStyle, XIMPreeditNothing | XIMStatusNothing, XNClientWindow, x11.window,
                                     XNFocusWindow, x11.window, nullptr);
    }
    if (x11.inputContext == nullptr) logWarning("No X input method: only plain ASCII typing is available");
    XMapWindow(display, x11.window);
    XFlush(display);
}

void releaseXResources(AppWindow::State::Platform& x11) {
    Display* display = x11.display;
    if (display == nullptr) return;
    if (x11.frameImage != nullptr) {
        x11.frameImage->data = nullptr;  // the pixel buffer belongs to State, not to the image
        XDestroyImage(x11.frameImage);
        x11.frameImage = nullptr;
    }
    if (x11.inputContext != nullptr) XDestroyIC(x11.inputContext);
    if (x11.inputMethod != nullptr) XCloseIM(x11.inputMethod);
    if (x11.graphicsContext != nullptr) XFreeGC(display, x11.graphicsContext);
    if (x11.window != 0) XDestroyWindow(display, x11.window);
    XCloseDisplay(display);
    x11.display = nullptr;
}

}  // namespace

AppWindow::State::~State() = default;

AppWindow::AppWindow(int width, int height, const char* title) : state(std::make_unique<State>()) {
    std::setlocale(LC_ALL, "");  // lets the input method deliver UTF-8 text
    XSetLocaleModifiers("");
    XSetErrorHandler(logXError);
    XSetIOErrorHandler(handleLostDisplay);
    state->platform = std::make_unique<State::Platform>();
    state->setScale(1.0f);
    state->platform->display = XOpenDisplay(nullptr);
    if (state->platform->display == nullptr) throw std::runtime_error("Cannot open the X display (is DISPLAY set?)");
    state->resize(width, height);  // never resized again: the X image points at this buffer
    try {
        createWindow(*state, title);
    } catch (...) {
        releaseXResources(*state->platform);
        throw;
    }
    logDebug("Window opened ({}x{}), font JetBrains Mono", width, height);
}

AppWindow::~AppWindow() { releaseXResources(*state->platform); }

void AppWindow::waitForInput(int timeoutMilliseconds, UserInput& input) {
    State::Platform& x11 = *state->platform;
    Display* display = x11.display;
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
                if (static_cast<Atom>(event.xclient.data.l[0]) == x11.deleteWindowMessage) input.closeRequested = true;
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
                if (x11.inputContext != nullptr) XSetICFocus(x11.inputContext);
                break;
            case FocusOut:
                if (x11.inputContext != nullptr) XUnsetICFocus(x11.inputContext);
                break;
            case KeyPress: {
                char text[64] = {};
                KeySym keySymbol = NoSymbol;
                int textLength = 0;
                if (x11.inputContext != nullptr) {
                    Status lookupStatus = 0;
                    textLength = Xutf8LookupString(x11.inputContext, &event.xkey, text, sizeof text - 1, &keySymbol, &lookupStatus);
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
        XQueryPointer(display, x11.window, &rootWindow, &childWindow, &rootX, &rootY, &input.mouseX, &input.mouseY, &buttonMask);
    }
}

void AppWindow::endFrame() {
    State::Platform& x11 = *state->platform;
    XPutImage(x11.display, x11.window, x11.graphicsContext, x11.frameImage, 0, 0, 0, 0, static_cast<unsigned>(state->width),
              static_cast<unsigned>(state->height));
    XFlush(x11.display);
}

// A fixed-size desktop window: one layout unit is one pixel, nothing scrolls, there is a real keyboard,
// and a call simply keeps running while the window is minimised.
bool AppWindow::isPortrait() const { return state->height > state->width; }
void AppWindow::setLayoutWidth(int) {}
void AppWindow::setContentHeight(int) {}
void AppWindow::setTextInput(TextInputKind) {}
void AppWindow::setCallInProgress(bool) {}
