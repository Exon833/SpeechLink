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

#include <charconv>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <optional>

namespace {

constexpr int windowWidth = 480;
constexpr int windowHeight = 640;
constexpr int margin = 20;
constexpr int contentWidth = windowWidth - 2 * margin;
constexpr char defaultPort[] = "47800";

enum FieldId { HostAddressField = 1, PortField = 2, PasswordField = 3 };

struct ScreenState {
    bool hostMode = true;
    bool muted = false;
    int focusedFieldId = PasswordField;
    std::string formError;  // shown instead of the call status when the form is filled in wrong
    TextFieldText hostAddress;
    TextFieldText port{defaultPort};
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
    if (state.hostMode) {
        worker.startHosting(*port, std::move(password));
    } else {
        worker.startJoining(std::string(state.hostAddress.view()), *port, std::move(password));
    }
}

void moveFocusToNextField(ScreenState& state) {
    if (state.hostMode) {
        state.focusedFieldId = state.focusedFieldId == PortField ? PasswordField : PortField;
    } else {
        state.focusedFieldId = state.focusedFieldId % 3 + 1;
    }
}

void drawScreen(AppWindow& window, const UserInput& input, ScreenState& state, CallWorker& worker) {
    const CallStatusSnapshot status = worker.snapshot();
    const bool formEnabled = status.phase == CallPhase::Idle;
    UiFrame frame{window, input, state.focusedFieldId};
    if (formEnabled && input.tabPressed) moveFocusToNextField(state);

    window.beginFrame();
    window.drawText(margin, 34, "SpeechLink", UiColor::Text);
    window.drawText(margin + 100, 34, "encrypted voice calls", UiColor::DimText);

    int y = 56;
    if (drawRadioOption(frame, {margin, y, 200, 22}, "Host a call", state.hostMode, formEnabled)) {
        state.hostMode = true;
        if (state.focusedFieldId == HostAddressField) state.focusedFieldId = PasswordField;
    }
    if (drawRadioOption(frame, {margin + 220, y, 200, 22}, "Join a call", !state.hostMode, formEnabled)) {
        state.hostMode = false;
    }
    y += 54;
    drawTextField(frame, HostAddressField, {margin, y, contentWidth - 110, 28}, "Host address (IP or name)",
                  state.hostAddress, false, formEnabled && !state.hostMode);
    drawTextField(frame, PortField, {margin + contentWidth - 100, y, 100, 28}, "Port", state.port, false, formEnabled);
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
    y += 50;

    window.fillRectangle({margin, y, contentWidth, 1}, UiColor::Border);
    y += 12;
    const bool showFormError = !state.formError.empty() && formEnabled;
    y = drawWrappedText(window, margin, y, contentWidth, showFormError ? state.formError : status.message,
                        showFormError ? UiColor::Danger : UiColor::Text);
    if (status.failedJoinAttempts > 0) {
        y = drawWrappedText(window, margin, y + 4, contentWidth,
                            status.joinsPaused
                                ? std::string("Joining is paused: 100 joins failed in the last hour, so someone may be "
                                              "guessing the password. Restart hosting (ideally with a new password) to reset.")
                                : std::format("Warning: {} failed join attempt(s) in the last hour. Someone may be guessing "
                                              "the password.", status.failedJoinAttempts),
                            UiColor::Danger);
    }
    y += 10;
    window.drawText(margin, y + window.fontAscent(), "Your microphone", UiColor::DimText);
    drawLevelMeter(window, {margin + 150, y, contentWidth - 150, 14}, state.muted ? 0.0f : status.microphoneLevel);
    y += 30;

    if (status.phase == CallPhase::InCall) {
        window.drawText(margin, y + window.fontAscent(),
                        status.hosting ? std::format("In the call ({} of {} people)", status.participants.size() + 1,
                                                     maximumCallParticipants)
                                       : std::string("Check code - read it out loud and compare:"),
                        UiColor::DimText);
        y += 24;
        for (const ParticipantInfo& participant : status.participants) {
            if (y > windowHeight - 40) break;
            window.fillRectangle({margin, y, contentWidth, 46}, UiColor::Panel);
            window.drawText(margin + 8, y + 18, participant.label, UiColor::Text);
            window.drawText(margin + 8, y + 37, "check code", UiColor::DimText);
            window.drawText(margin + 100, y + 37, participant.checkCode, UiColor::Positive);
            drawLevelMeter(window, {margin + contentWidth - 130, y + 27, 120, 10}, participant.level);
            y += 52;
        }
    }
    window.drawText(margin, windowHeight - 12, "Free software, GNU GPL v3 or later", UiColor::DimText);
    window.endFrame();
}

}  // namespace

int main() {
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
