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

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <optional>

namespace {

constexpr int windowWidth = 520;
constexpr int windowHeight = 780;
constexpr int margin = 20;
constexpr int contentWidth = windowWidth - 2 * margin;
constexpr char defaultPort[] = "47800";

enum FieldId { HostAddressField = 1, PortField = 2, NameField = 3, PasswordField = 4 };

struct ScreenState {
    bool hostMode = true;
    bool muted = false;
    bool allowMicrophoneChoice = false;  // consent, off by default
    int focusedFieldId = NameField;
    std::size_t participantScrollOffset = 0;  // first participant row shown, changed with the mouse wheel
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

void drawParticipantRow(UiFrame& frame, int y, const ParticipantInfo& participant, CallWorker& worker) {
    AppWindow& window = frame.window;
    window.fillRectangle({margin, y, contentWidth, 52}, UiColor::Panel);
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
        return;
    }
    const std::string current = participant.chosenMicrophone < participant.microphones.size()
                                    ? participant.microphones[participant.chosenMicrophone]
                                    : std::string("default microphone");
    if (drawButton(frame, chooser, "Hear: " + current, true, UiColor::Field)) {
        worker.chooseMicrophone(participant.participantId, nextMicrophoneChoice(participant));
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
        // Rows are 52 px tall with 6 px between them. When not everyone fits, one line is kept free for the
        // scroll hint and the mouse wheel moves through the list, so every person can be reached.
        const int listBottom = windowHeight - 30;
        const std::size_t total = status.participants.size();
        const auto rowsFitting = [&](int bottom) { return static_cast<std::size_t>(std::max(0, (bottom - y + 6) / 58)); };
        const std::size_t visibleRows = total <= rowsFitting(listBottom)
                                            ? total
                                            : std::max<std::size_t>(1, rowsFitting(listBottom - window.lineHeight()));
        const std::size_t largestOffset = total - std::min(total, visibleRows);
        const long requestedOffset = static_cast<long>(state.participantScrollOffset) + input.scrollSteps;
        state.participantScrollOffset = static_cast<std::size_t>(std::clamp<long>(requestedOffset, 0, static_cast<long>(largestOffset)));
        for (std::size_t row = 0; row < visibleRows && state.participantScrollOffset + row < total; ++row) {
            drawParticipantRow(frame, y, status.participants[state.participantScrollOffset + row], worker);
            y += 58;
        }
        if (visibleRows < total) {
            const std::size_t below = total - state.participantScrollOffset - std::min(visibleRows, total - state.participantScrollOffset);
            window.drawText(margin, y + window.fontAscent(),
                            std::format("Scroll with the mouse wheel: {} above, {} below", state.participantScrollOffset, below),
                            UiColor::DimText);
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
