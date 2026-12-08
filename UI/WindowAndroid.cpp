// SpeechLink - the Android window: the whole screen, shown through ANativeWindow, with touch input and
// the on-screen keyboard (both forwarded by the Java activity). SPDX-License-Identifier: GPL-3.0-or-later
//
// The layout is scaled so its width fills the screen; a page taller than the screen scrolls by dragging,
// and a short tap is a click. Nothing is drawn behind the status bar, navigation bar or keyboard.
#include "UI/WindowState.hpp"

#include "Android/AndroidPlatform.hpp"
#include "Functions/DebugLog.hpp"

#include <algorithm>
#include <android/native_window.h>
#include <cmath>
#include <android_native_app_glue.h>
#include <sodium.h>

namespace {

constexpr float dragThresholdLayoutUnits = 6.0f;  // a finger moving less than this is still a tap
constexpr int touchDown = 0, touchUp = 1, touchMove = 2, touchCancel = 3;

}  // namespace

struct AppWindow::State::Platform {
    ANativeWindow* configuredWindow = nullptr;  // the window whose buffer format was set
    int layoutWidth = 0, contentHeight = 0;
    TextInputKind textInput = TextInputKind::None;
    bool tappedThisFrame = false, callInProgress = false;
    bool touching = false, dragging = false;
    float touchStartY = 0, lastTouchY = 0;
    std::array<AndroidPlatform::InputEvent, 64> events{};  // taken, but not yet handled (see waitForInput)
    std::size_t eventCount = 0;
    ~Platform() { sodium_memzero(events.data(), sizeof events); }
};

AppWindow::State::~State() = default;

AppWindow::AppWindow(int, int, const char*) : state(std::make_unique<State>()) {
    state->platform = std::make_unique<State::Platform>();
    state->resize(1, 1);  // the real size is known once Android gives the app its window
    state->setScale(1.0f);
}

AppWindow::~AppWindow() = default;

// Applies the newest window size and insets to the drawing state.
static void followWindowGeometry(AppWindow::State& state) {
    android_app* app = AndroidPlatform::application();
    if (app == nullptr || app->window == nullptr) return;
    const int width = ANativeWindow_getWidth(app->window), height = ANativeWindow_getHeight(app->window);
    if (width <= 0 || height <= 0) return;
    if (width != state.width || height != state.height) {
        state.resize(width, height);
        logDebug("Screen {}x{} pixels", width, height);
    }
    int insetTop = 0, insetBottom = 0;
    AndroidPlatform::insets(insetTop, insetBottom);
    state.originY = state.clipTop = std::clamp(insetTop, 0, height / 2);
    state.clipBottom = std::max(state.clipTop, height - std::clamp(insetBottom, 0, height / 2 + height / 4));
}

void AppWindow::waitForInput(int timeoutMilliseconds, UserInput& input) {
    State::Platform& platform = *state->platform;
    if (platform.eventCount == 0) {
        input.closeRequested = AndroidPlatform::processLifecycleEvents(timeoutMilliseconds);
    } else {
        input.closeRequested = AndroidPlatform::processLifecycleEvents(0);  // events are waiting: no sleep
    }
    followWindowGeometry(*state);
    platform.eventCount += AndroidPlatform::takeInputEvents(std::span(platform.events).subspan(platform.eventCount));
    platform.tappedThisFrame = false;

    // The text field applies backspaces before typed text, and a tap or Tab moves the focus first, so a
    // frame takes events only while that order keeps their meaning; the rest waits for the next frame.
    std::size_t handled = 0;
    for (; handled < platform.eventCount; ++handled) {
        const AndroidPlatform::InputEvent& event = platform.events[handled];
        const bool typedSomething = input.typedLength > 0 || input.backspaceCount > 0;
        using Kind = AndroidPlatform::InputEvent::Kind;
        if (event.kind == Kind::Touch && (!std::isfinite(event.x) || !std::isfinite(event.y))) continue;
        if (event.kind == Kind::Text) {
            if (input.typedLength + event.textLength > input.typedBytes.size()) break;
            std::copy_n(event.text.begin(), event.textLength, input.typedBytes.begin() + static_cast<std::ptrdiff_t>(input.typedLength));
            input.typedLength += event.textLength;
        } else if (event.kind == Kind::Backspace) {
            if (input.typedLength > 0) break;
            input.backspaceCount += event.count;
        } else if (event.kind == Kind::Enter || event.kind == Kind::Tab) {
            if (event.kind == Kind::Tab && typedSomething) break;
            (event.kind == Kind::Enter ? input.enterPressed : input.tabPressed) = true;
            ++handled;
            break;
        } else if (event.touchAction == touchDown) {
            platform.touching = true;
            platform.dragging = false;
            platform.touchStartY = platform.lastTouchY = event.y;
        } else if (event.touchAction == touchMove && platform.touching) {
            if (!platform.dragging && std::abs(event.y - platform.touchStartY) > dragThresholdLayoutUnits * state->scale) {
                platform.dragging = true;
                logDebug("Touch: dragging the page");
            }
            if (platform.dragging) state->scrollY -= (event.y - platform.lastTouchY) / state->scale;
            platform.lastTouchY = event.y;
        } else if (event.touchAction == touchUp && platform.touching && !platform.dragging) {
            if (typedSomething) break;
            platform.touching = false;
            input.mouseClicked = platform.tappedThisFrame = true;
            const float layoutHeight = state->scrollY + static_cast<float>(state->height) / state->scale;
            input.mouseX = static_cast<int>(std::clamp(event.x / state->scale, 0.0f, static_cast<float>(state->width) / state->scale));
            input.mouseY = static_cast<int>(
                std::clamp((event.y - static_cast<float>(state->originY)) / state->scale + state->scrollY, 0.0f, layoutHeight));
            logDebug("Touch: tap at layout {},{} (screen {:.0f},{:.0f})", input.mouseX, input.mouseY, event.x, event.y);
            ++handled;
            break;
        } else if (event.touchAction == touchUp || event.touchAction == touchCancel) {
            if (event.touchAction == touchCancel) logDebug("Touch: cancelled by Android");
            platform.touching = false;
        }
    }
    std::move(platform.events.begin() + static_cast<std::ptrdiff_t>(handled),
              platform.events.begin() + static_cast<std::ptrdiff_t>(platform.eventCount), platform.events.begin());
    platform.eventCount -= handled;
    sodium_memzero(platform.events.data() + platform.eventCount, (platform.events.size() - platform.eventCount) * sizeof(AndroidPlatform::InputEvent));
}

void AppWindow::endFrame() {
    android_app* app = AndroidPlatform::application();
    if (app == nullptr || app->window == nullptr) return;  // in the background: nothing to show
    ANativeWindow* window = app->window;
    if (window != state->platform->configuredWindow) {
        ANativeWindow_setBuffersGeometry(window, 0, 0, AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM);
        state->platform->configuredWindow = window;
    }
    ANativeWindow_Buffer buffer{};
    if (ANativeWindow_lock(window, &buffer, nullptr) != 0) return;
    if (buffer.format == AHARDWAREBUFFER_FORMAT_R8G8B8X8_UNORM || buffer.format == AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM) {
        const int rows = std::min(buffer.height, state->height), columns = std::min(buffer.width, state->width);
        for (int y = 0; y < rows; ++y) {
            const std::uint32_t* source = state->pixels.data() + static_cast<std::size_t>(y) * static_cast<std::size_t>(state->width);
            auto* target = static_cast<std::uint32_t*>(buffer.bits) + static_cast<std::size_t>(y) * static_cast<std::size_t>(buffer.stride);
            for (int x = 0; x < columns; ++x) {  // 0x00RRGGBB to the bytes R, G, B, X (little-endian 0xXXBBGGRR)
                const std::uint32_t pixel = source[x];
                target[x] = 0xFF000000u | (pixel & 0x00FF00u) | ((pixel >> 16) & 0xFFu) | ((pixel & 0xFFu) << 16);
            }
        }
    } else {
        logError("Unexpected screen buffer format {}", buffer.format);
    }
    ANativeWindow_unlockAndPost(window);
}

bool AppWindow::isPortrait() const { return state->height > state->width; }

void AppWindow::setLayoutWidth(int layoutWidth) {
    state->platform->layoutWidth = layoutWidth;
    if (state->width > 1 && layoutWidth > 0) state->setScale(static_cast<float>(state->width) / static_cast<float>(layoutWidth));
}

void AppWindow::setContentHeight(int layoutHeight) {
    state->platform->contentHeight = layoutHeight;
    const float visible = static_cast<float>(state->clipBottom - state->clipTop) / state->scale;
    state->scrollY = std::clamp(state->scrollY, 0.0f, std::max(0.0f, static_cast<float>(layoutHeight) - visible));
}

void AppWindow::setTextInput(TextInputKind kind) {
    State::Platform& platform = *state->platform;
    // Shown again on every tap into a field, in case the person closed the keyboard meanwhile.
    if (kind == platform.textInput && !(kind != TextInputKind::None && platform.tappedThisFrame)) return;
    platform.textInput = kind;
    logDebug("On-screen keyboard: {}", kind == TextInputKind::None ? "hidden" : "shown");
    AndroidPlatform::setTextInputMode(static_cast<int>(kind));
}

void AppWindow::setCallInProgress(bool inCall) {
    if (inCall == state->platform->callInProgress) return;
    state->platform->callInProgress = inCall;
    AndroidPlatform::setCallInProgress(inCall);
}
