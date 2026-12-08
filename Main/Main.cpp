// SpeechLink - end-to-end encrypted peer-to-peer voice calls.
// Copyright (C) 2026 SpeechLink contributors
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. It is distributed WITHOUT ANY WARRANTY; see the
// LICENSE file for details.
#include "Functions/CallWorker.hpp"
#include "Functions/DebugLog.hpp"
#include "UI/Widgets.hpp"
#ifdef __ANDROID__
#include "Android/AndroidPlatform.hpp"
#include <android_native_app_glue.h>
#endif

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <limits>
#include <optional>

namespace {

constexpr int controlsWidth = 520;  // the left column: call setup and participants
constexpr int windowWidth = 980;    // plus the camera panel on the right
constexpr int windowHeight = 780;
constexpr int margin = 20;
constexpr int contentWidth = controlsWidth - 2 * margin;
// A portrait (phone) screen shows the same controls as one scrolling page, controlsWidth wide:
// the camera panel goes below the participants instead of beside them.
struct CameraPanelPlace {
    int x, top, width;
};
constexpr int participantRowHeight = 98;
constexpr int participantRowStep = 104;
constexpr char defaultPort[] = "47800";

enum FieldId { HostAddressField = 1, PortField = 2, NameField = 3, PasswordField = 4 };

struct ScreenState {
    bool hostMode = true;
    bool muted = false;
    bool allowMicrophoneChoice = false;  // consent, off by default
    int focusedFieldId = windowUsesTouchScreen ? 0 : NameField;  // 0 = none: no keyboard pops up at start
    std::size_t participantScrollOffset = 0;  // first participant row shown, changed with the mouse wheel
    // Camera settings (sent to the call worker every frame).
    bool cameraOn = false;
    std::vector<CameraDevice> cameras = listCameras();
    std::size_t cameraIndex = 0;
    std::size_t resolutionIndex = 0;   // 320x240
    std::size_t frameRateIndex = 1;    // 15 frames/s
    std::vector<ParticipantReference> allowedViewers;  // exact people (id + join generation), never bare ids
    std::string formError;  // shown instead of the call status when the form is filled in wrong
    TextFieldText hostAddress;
    TextFieldText port{defaultPort};
    TextFieldText name;
    TextFieldText password;
};

std::optional<std::uint16_t> parsePort(std::string_view text) {
    unsigned int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc() || end != text.data() + text.size() || value == 0 || value > 65535) return std::nullopt;
    return static_cast<std::uint16_t>(value);
}

void startCall(ScreenState& state, CallWorker& worker) {
    const auto port = parsePort(state.port.view());
    if (!port) {
        state.formError = "The port must be a number from 1 to 65535.";
        return;
    }
    if (!state.hostMode && state.hostAddress.view().empty()) {
        state.formError = "Enter the host's address (IP or name).";
        return;
    }
    if (state.name.view().size() > maximumNameBytes || !isDisplayableText(state.name.view())) {
        state.formError = std::format("Your name may be at most {} bytes long.", maximumNameBytes);
        return;
    }
    if (state.password.overflowed()) {
        state.formError = "The password is too long (at most 256 bytes). Remove some characters.";
        return;
    }
    if (const std::string problem = checkPasswordRules(state.password.characterCount()); !problem.empty()) {
        state.formError = problem;
        return;
    }
    state.formError.clear();
    SecureBuffer password = state.password.secureCopy();
    state.password.clear();  // the field is emptied as soon as the call starts
    const std::string name(state.name.view());
    if (state.hostMode) {
        worker.startHosting(*port, std::move(password), name);
    } else {
        worker.startJoining(std::string(state.hostAddress.view()), *port, std::move(password), name);
    }
}

void moveFocusToNextField(ScreenState& state) {
    static constexpr int hostOrder[] = {PortField, NameField, PasswordField};
    static constexpr int joinOrder[] = {HostAddressField, PortField, NameField, PasswordField};
    const std::span<const int> order = state.hostMode ? std::span<const int>(hostOrder) : std::span<const int>(joinOrder);
    const auto current = std::find(order.begin(), order.end(), state.focusedFieldId);
    state.focusedFieldId = (current == order.end() || current + 1 == order.end()) ? order.front() : *(current + 1);
}

// The microphone choice cycles: their default, then each microphone they share, then back to default.
std::uint8_t nextMicrophoneChoice(const ParticipantInfo& participant) {
    if (participant.chosenMicrophone == defaultMicrophoneChoice) return participant.microphones.empty() ? defaultMicrophoneChoice : 0;
    const std::size_t next = participant.chosenMicrophone + 1u;
    return next < participant.microphones.size() ? static_cast<std::uint8_t>(next) : defaultMicrophoneChoice;
}

void drawParticipantRow(UiFrame& frame, int y, const ParticipantInfo& participant, CallWorker& worker, ScreenState& state,
                        const std::vector<ParticipantInfo>& everyone) {
    AppWindow& window = frame.window;
    window.fillRectangle({margin, y, contentWidth, participantRowHeight}, UiColor::Panel);
    window.drawText(margin + 8, y + 18, fitText(window, participant.name, 150), UiColor::Text);
    window.drawText(margin + 165, y + 18, fitText(window, participant.detail, contentWidth - 175), UiColor::DimText);
    if (!participant.checkCode.empty()) {
        window.drawText(margin + 8, y + 40, "check code", UiColor::DimText);
        window.drawText(margin + 95, y + 40, participant.checkCode, UiColor::Positive);
    }
    if (participant.levelKnown) drawLevelMeter(window, {margin + 165, y + 31, 90, 10}, participant.level);
    const ScreenRectangle chooser{margin + 265, y + 26, contentWidth - 273, 22};  // right of the meter, 10 px gap
    if (!participant.allowsMicrophoneChoice || participant.microphones.empty()) {
        window.drawText(chooser.x + 6, y + 40, "Default microphone only", UiColor::DimText);
    } else {
        const std::string current = participant.chosenMicrophone < participant.microphones.size()
                                        ? participant.microphones[participant.chosenMicrophone]
                                        : std::string("default microphone");
        if (drawButton(frame, chooser, "Hear: " + current, true, UiColor::Field)) {
            worker.chooseMicrophone(participant.participantId, nextMicrophoneChoice(participant));
        }
    }
    // Camera: who may see mine (rebuilt from the exact people in the call, never from stale ids) ...
    if (drawCheckbox(frame, {margin + 8, y + 52, 200, 20}, "May see my camera", participant.mayWatchMyCamera, true)) {
        state.allowedViewers.clear();
        for (const ParticipantInfo& other : everyone) {
            const bool allowed = other.participantId == participant.participantId ? !participant.mayWatchMyCamera : other.mayWatchMyCamera;
            if (allowed) state.allowedViewers.push_back({other.participantId, other.joinGeneration});
        }
    }
    // End-to-end video check: the same 20 characters on both screens means nobody is in the middle.
    if (participant.videoKeyChanged) {
        window.drawText(margin + 8, y + 88, "Video key changed: do not trust (possible attack)", UiColor::DangerText);
    } else if (!participant.videoCode.empty()) {
        window.drawText(margin + 8, y + 88, "video code", UiColor::DimText);
        window.drawText(margin + 100, y + 88, participant.videoCode, UiColor::Positive);
    }
    // ... and whose camera I watch.
    const ScreenRectangle watchButton{margin + contentWidth - 150, y + 52, 142, 20};
    if (participant.cameraAvailable || participant.watchingThem) {
        if (drawButton(frame, watchButton, participant.watchingThem ? "Stop watching" : "Watch camera", true,
                       participant.watchingThem ? UiColor::Danger : UiColor::Accent)) {
            worker.watchCamera(participant.watchingThem ? noCameraWatched : participant.participantId);
        }
    } else {
        window.drawText(watchButton.x + 4, y + 66, "No camera for you", UiColor::DimText);
    }
}

// The right column: the camera being watched, the own camera and its settings.
// Returns the y position below the panel.
int drawCameraPanel(UiFrame& frame, ScreenState& state, const CallStatusSnapshot& status, const CameraPanelPlace& place) {
    AppWindow& window = frame.window;
    const int x = place.x, cameraPanelWidth = place.width;
    window.drawText(x, place.top + 34, "Camera", UiColor::Text);
    const ScreenRectangle watchedArea{x, place.top + 56, cameraPanelWidth, cameraPanelWidth * 3 / 4};
    window.fillRectangle(watchedArea, UiColor::Field);
    window.outlineRectangle(watchedArea, UiColor::Border);
    std::string watchedName;
    bool watchingSomeone = false;
    for (const ParticipantInfo& participant : status.participants) {
        if (participant.watchingThem) watchedName = participant.name, watchingSomeone = true;
    }
    if (status.watchedCamera && watchingSomeone) {  // never the last picture of someone who has left
        window.drawImage({watchedArea.x + 1, watchedArea.y + 1, watchedArea.width - 2, watchedArea.height - 2}, *status.watchedCamera);
    } else {
        drawWrappedText(window, watchedArea.x + 16, watchedArea.y + watchedArea.height / 2 - 20, watchedArea.width - 32,
                        watchedName.empty() ? "Not watching anyone. Press \"Watch camera\" next to a person who shares their camera with you."
                                            : "Waiting for " + watchedName + "'s camera...",
                        UiColor::DimText);
    }
    int y = watchedArea.y + watchedArea.height + 8;
    if (!watchedName.empty()) window.drawText(x, y + window.fontAscent(), fitText(window, "Watching: " + watchedName, cameraPanelWidth), UiColor::Text);
    y += 28;

    const ScreenRectangle previewArea{x, y, 200, 150};
    window.fillRectangle(previewArea, UiColor::Field);
    window.outlineRectangle(previewArea, state.cameraOn ? UiColor::Danger : UiColor::Border);
    if (status.ownCameraPreview) {
        window.drawImage({previewArea.x + 1, previewArea.y + 1, previewArea.width - 2, previewArea.height - 2}, *status.ownCameraPreview);
    } else {
        const bool inCall = status.phase == CallPhase::InCall;
        window.drawText(previewArea.x + 12, previewArea.y + 80,
                        !state.cameraOn ? "Your camera is off" : inCall ? "Starting camera..." : "Starts in a call", UiColor::DimText);
    }
    const int controlsX = x + 215, settingsWidth = cameraPanelWidth - 215;
    if (drawCheckbox(frame, {controlsX, y, settingsWidth, 22}, "Camera on", state.cameraOn, true)) state.cameraOn = !state.cameraOn;
    const std::string cameraName = state.cameras.empty() ? std::string("none found") : state.cameras[state.cameraIndex % state.cameras.size()].name;
    if (drawButton(frame, {controlsX, y + 30, settingsWidth, 24}, "Camera: " + cameraName, true, UiColor::Field)) {
        state.cameras = listCameras();  // also picks up a camera plugged in since
        state.cameraIndex = state.cameras.empty() ? 0 : (state.cameraIndex + 1) % state.cameras.size();
    }
    const auto& resolution = videoResolutionChoices[state.resolutionIndex];
    if (drawButton(frame, {controlsX, y + 60, settingsWidth, 24}, std::format("Size: {}x{}", resolution[0], resolution[1]), true, UiColor::Field)) {
        state.resolutionIndex = (state.resolutionIndex + 1) % videoResolutionChoices.size();
    }
    if (drawButton(frame, {controlsX, y + 90, settingsWidth, 24}, std::format("Rate: {} frames/s", videoFrameRateChoices[state.frameRateIndex]),
                   true, UiColor::Field)) {
        state.frameRateIndex = (state.frameRateIndex + 1) % videoFrameRateChoices.size();
    }
    const std::string cameraState = !status.cameraMessage.empty() ? status.cameraMessage
                                    : !state.cameraOn             ? std::string("Off.")
                                    : status.phase != CallPhase::InCall ? std::string("The camera starts when you are in a call.")
                                    : status.myCameraWatchers > 0 ? std::format("ON: watched by {} person(s).", status.myCameraWatchers)
                                                                  : std::string("ON: nobody is watching.");
    drawWrappedText(window, controlsX, y + 122, settingsWidth, cameraState,
                    !status.cameraMessage.empty() ? UiColor::DangerText : state.cameraOn ? UiColor::Positive : UiColor::DimText);
    y += 166;
    return drawWrappedText(window, x, y, cameraPanelWidth,
                    "Only people you tick \"May see my camera\" can watch it, and only while it is on. Video is encrypted "
                    "between the two of you: the host relays it but cannot see it. To rule out a host in the middle, "
                    "compare the green video code with that person, ideally in person or over another channel.",
                    UiColor::DimText);
}

void drawScreen(AppWindow& window, const UserInput& input, ScreenState& state, CallWorker& worker) {
    const CallStatusSnapshot status = worker.snapshot();
    const bool formEnabled = status.phase == CallPhase::Idle;
    const bool onePage = window.isPortrait();
    window.setLayoutWidth(onePage ? controlsWidth : windowWidth);
    window.setCallInProgress(status.phase != CallPhase::Idle);
    if (windowUsesTouchScreen && input.mouseClicked) state.focusedFieldId = 0;  // a tap outside the fields closes the keyboard
    UiFrame frame{window, input, state.focusedFieldId};
    if (formEnabled && input.tabPressed) moveFocusToNextField(state);

    window.beginFrame();
    window.drawText(margin, 34, "SpeechLink", UiColor::Text);
    window.drawText(margin + 100, 34, "encrypted voice calls", UiColor::DimText);

    int y = 56;
    if (drawRadioOption(frame, {margin, y, 200, 22}, "Host a call", state.hostMode, formEnabled)) {
        state.hostMode = true;
        if (state.focusedFieldId == HostAddressField) state.focusedFieldId = NameField;
    }
    if (drawRadioOption(frame, {margin + 240, y, 200, 22}, "Join a call", !state.hostMode, formEnabled)) {
        state.hostMode = false;
    }
    y += 54;
    drawTextField(frame, HostAddressField, {margin, y, contentWidth - 110, 28}, "Host address (IP or name)",
                  state.hostAddress, false, formEnabled && !state.hostMode);
    drawTextField(frame, PortField, {margin + contentWidth - 100, y, 100, 28}, "Port", state.port, false, formEnabled);
    y += 56;
    drawTextField(frame, NameField, {margin, y, contentWidth, 28}, "Your name (shown to the others, optional)",
                  state.name, false, formEnabled);
    y += 56;
    drawTextField(frame, PasswordField, {margin, y, contentWidth, 28}, "Password (at least 12 characters, same for everyone)",
                  state.password, true, formEnabled);
    if (state.password.overflowed()) state.formError = "The password is too long (at most 256 bytes).";
    y += 44;

    const ScreenRectangle mainButton{margin, y, contentWidth - 130, 34};
    if (formEnabled) {
        if (drawButton(frame, mainButton, state.hostMode ? "Start hosting" : "Join", true, UiColor::Accent) ||
            (input.enterPressed && state.focusedFieldId == PasswordField)) {
            startCall(state, worker);
        }
    } else if (status.phase == CallPhase::Ending) {
        drawButton(frame, mainButton, "Ending...", false, UiColor::Panel);
    } else if (drawButton(frame, mainButton, status.phase == CallPhase::Connecting ? "Cancel" : "Hang up", true, UiColor::Danger)) {
        worker.requestHangUp();
    }
    if (drawButton(frame, {margin + contentWidth - 120, y, 120, 34}, state.muted ? "Unmute" : "Mute",
                   true, state.muted ? UiColor::Danger : UiColor::Panel)) {
        state.muted = !state.muted;
        worker.setMuted(state.muted);
    }
    y += 44;
    if (drawCheckbox(frame, {margin, y, contentWidth, 22}, "Let others choose which of my microphones they hear",
                     state.allowMicrophoneChoice, true)) {
        state.allowMicrophoneChoice = !state.allowMicrophoneChoice;
        worker.setAllowMicrophoneChoice(state.allowMicrophoneChoice);
    }
    y += 32;

    window.fillRectangle({margin, y, contentWidth, 1}, UiColor::Border);
    y += 12;
    const bool showFormError = !state.formError.empty() && formEnabled;
    y = drawWrappedText(window, margin, y, contentWidth, showFormError ? state.formError : status.message,
                        showFormError ? UiColor::DangerText : UiColor::Text);
    if (status.failedJoinAttempts > 0 || status.joinsPaused) {
        y = drawWrappedText(window, margin, y + 4, contentWidth,
                            status.joinsPaused
                                ? std::string("Joining is paused: 100 joins failed in the last hour, so someone may be "
                                              "guessing the password. Restart hosting (ideally with a new password) to reset.")
                                : std::format("Warning: {} failed join attempt(s) in the last hour. Someone may be guessing "
                                              "the password.", status.failedJoinAttempts),
                            UiColor::DangerText);
    }
    if (!status.microphonesOthersHear.empty()) {
        std::string heard;
        for (const std::string& microphone : status.microphonesOthersHear) heard += (heard.empty() ? "" : ", ") + microphone;
        y = drawWrappedText(window, margin, y + 4, contentWidth, "Someone is listening to your: " + heard, UiColor::Positive);
    }
    y += 10;
    window.drawText(margin, y + window.fontAscent(), "Your microphone", UiColor::DimText);
    drawLevelMeter(window, {margin + 150, y, contentWidth - 150, 14}, state.muted ? 0.0f : status.microphoneLevel);
    y += 30;

    if (status.phase == CallPhase::InCall) {
        window.drawText(margin, y + window.fontAscent(),
                        status.hosting ? std::format("In the call ({} of {} people)", status.participants.size() + 1,
                                                     maximumCallParticipants)
                                       : std::string("In the call (compare the host's check code out loud)"),
                        UiColor::DimText);
        y += 24;
        // When not everyone fits, one line is kept free for the scroll hint and the mouse wheel moves through
        // the list, so every person can be reached. On one scrolling page every row is shown.
        const int listBottom = onePage ? std::numeric_limits<int>::max() / 2 : windowHeight - 30;
        const std::size_t total = status.participants.size();
        const auto rowsFitting = [&](int bottom) {
            return static_cast<std::size_t>(std::max(0, (bottom - y + participantRowStep - participantRowHeight) / participantRowStep));
        };
        const std::size_t visibleRows = total <= rowsFitting(listBottom)
                                            ? total
                                            : std::max<std::size_t>(1, rowsFitting(listBottom - window.lineHeight()));
        const std::size_t largestOffset = total - std::min(total, visibleRows);
        const long requestedOffset = static_cast<long>(state.participantScrollOffset) + input.scrollSteps;
        state.participantScrollOffset = static_cast<std::size_t>(std::clamp<long>(requestedOffset, 0, static_cast<long>(largestOffset)));
        for (std::size_t row = 0; row < visibleRows && state.participantScrollOffset + row < total; ++row) {
            drawParticipantRow(frame, y, status.participants[state.participantScrollOffset + row], worker, state, status.participants);
            y += participantRowStep;
        }
        if (visibleRows < total) {
            const std::size_t below = total - state.participantScrollOffset - std::min(visibleRows, total - state.participantScrollOffset);
            window.drawText(margin, y + window.fontAscent(),
                            std::format("Scroll with the mouse wheel: {} above, {} below", state.participantScrollOffset, below),
                            UiColor::DimText);
        }
    }
    int pageBottom = windowHeight;
    if (onePage) {
        window.fillRectangle({margin, y + 8, contentWidth, 1}, UiColor::Border);
        pageBottom = drawCameraPanel(frame, state, status, {margin, y + 8, contentWidth}) + 40;
    } else {
        window.fillRectangle({controlsWidth, 20, 1, windowHeight - 40}, UiColor::Border);  // divides the two columns
        drawCameraPanel(frame, state, status, {controlsWidth + margin, 0, windowWidth - controlsWidth - 2 * margin});
    }
    // The window's camera choices go to the call worker every frame (cheap, and always current).
    CameraSettings settings;
    settings.cameraOn = state.cameraOn;
    settings.devicePath = state.cameras.empty() ? std::string() : state.cameras[state.cameraIndex % state.cameras.size()].devicePath;
    settings.quality = {videoResolutionChoices[state.resolutionIndex][0], videoResolutionChoices[state.resolutionIndex][1],
                        videoFrameRateChoices[state.frameRateIndex]};
    settings.allowedViewers = state.allowedViewers;
    worker.setCameraSettings(settings);
    window.drawText(margin, pageBottom - 12, "Free software, GNU GPL v3 or later", UiColor::DimText);
    window.setContentHeight(pageBottom);
    const bool typing = formEnabled && state.focusedFieldId != 0 && (!state.hostMode || state.focusedFieldId != HostAddressField);
    window.setTextInput(!typing                                  ? TextInputKind::None
                        : state.focusedFieldId == PasswordField ? TextInputKind::Password
                        : state.focusedFieldId == PortField     ? TextInputKind::Number
                                                                : TextInputKind::Text);
    window.endFrame();
}

}  // namespace

// The whole program: run by main() on Linux and by android_main() on Android.
int runSpeechLink() {
    if (!initializeSecureProcess()) return 1;
    try {
        AppWindow window(windowWidth, windowHeight, "SpeechLink");
        CallWorker worker;
        ScreenState state;
        logInfo("SpeechLink started");
        while (true) {
            UserInput input;  // wiped when it goes out of scope, as it may hold password characters
            window.waitForInput(50, input);  // 20 redraws a second keeps the meters live
            if (input.closeRequested) break;
            drawScreen(window, input, state, worker);
        }
        worker.requestHangUp();
        if (!worker.waitUntilStopped(std::chrono::seconds(3))) {
            // A stuck audio device must not keep the program open; the OS frees all memory at exit.
            logError("The call did not stop within 3 seconds; exiting anyway");
            std::_Exit(1);
        }
    } catch (const std::exception& error) {
        logError("Fatal: {}", error.what());
        return 1;
    }
    logInfo("SpeechLink closed");
    return 0;
}

#ifdef __ANDROID__
void android_main(android_app* app) { AndroidPlatform::runWithActivity(app, runSpeechLink); }
#else
int main() { return runSpeechLink(); }
#endif
