// SpeechLink - runs a call in the background and reports its state to the window.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Threads during a call:
//   session thread    - sets up, does the join handshake, then receives and decrypts packets
//   audio thread      - every 20 ms: microphone -> mix -> encode -> encrypt -> send, and mix -> speaker
//   handshake thread  - (host only, inside CallSession) answers join requests
// The window thread only calls the public functions below. None of them block for long and none
// touch key material, so the window stays responsive whatever the network or audio devices do.
#pragma once

#include "Functions/SecureMemory.hpp"
#include "Network/CallSession.hpp"

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

enum class CallPhase { Idle, Connecting, InCall, Ending };

struct CallStatusSnapshot {
    CallPhase phase = CallPhase::Idle;
    bool hosting = false;
    std::string message = "Choose Host or Join, enter the password and press Start.";
    std::vector<ParticipantInfo> participants;
    float microphoneLevel = 0.0f;
    int failedJoinAttempts = 0;
    bool joinsPaused = false;  // host: too many failed joins in the last hour
};

class CallWorker {
public:
    ~CallWorker();  // waits for the call threads
    // Both take ownership of the password (exact length, in secure memory) and wipe it when done.
    // Only call them while the phase is Idle.
    void startHosting(std::uint16_t port, SecureBuffer password);
    void startJoining(const std::string& hostName, std::uint16_t port, SecureBuffer password);
    void requestHangUp();  // returns at once; the phase becomes Idle when the call has ended
    // For program exit: true once the call threads have finished (or there were none).
    bool waitUntilStopped(std::chrono::milliseconds timeLimit);
    void setMuted(bool muted) { microphoneMuted = muted; }
    CallStatusSnapshot snapshot();

private:
    void launch(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password);
    void runSession(bool hosting, std::string hostName, std::uint16_t port, SecureBuffer password);
    std::string runCall(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password,
                        std::unique_ptr<CallSession>& session, std::thread& audioThread);
    void runAudioLoop(CallSession& session);
    void mixAndSendOneFrame(CallSession& session, const VoiceFrame& microphone, VoiceFrame& everyoneMixed);
    void setStatus(CallPhase phase, const std::string& message);

    std::thread sessionThread;
    std::atomic<bool> stopRequested = false;
    std::atomic<bool> sessionFinished = true;
    std::atomic<bool> microphoneMuted = false;
    std::atomic<float> microphoneLevel = 0.0f;
    std::mutex statusMutex;
    CallStatusSnapshot status;  // guarded by statusMutex
};

// Returns an empty string if the password is acceptable, otherwise the reason.
std::string checkPasswordRules(std::size_t passwordLength);
