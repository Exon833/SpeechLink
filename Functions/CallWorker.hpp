// SpeechLink - runs a call in the background and reports its state to the window.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Threads during a call:
//   session thread    - sets up, does the join handshake, then receives and decrypts packets,
//                       and keeps the name, consent and microphone list in step with the window
//   audio thread      - every 20 ms: microphones -> per-listener mixes -> encode -> encrypt -> send,
//                       and this person's own mix -> speaker
//   handshake thread  - (host only, inside CallSession) answers join requests
//   recording threads - one per extra microphone that a listener chose (only with consent)
//   video thread      - camera -> preview and (only while an allowed viewer watches) VP8 -> paced packets;
//                       decodes the camera this person watches
//   camera thread     - reads the camera, only while "Camera on" is ticked
// The window thread only calls the public functions below. None of them block for long and none
// touch key material, so the window stays responsive whatever the network or audio devices do.
#pragma once

#include "Audio/MicrophoneSources.hpp"
#include "Video/CameraCapture.hpp"
#include "Functions/SecureMemory.hpp"
#include "Network/CallSession.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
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
    std::vector<std::string> microphonesOthersHear;  // which of my microphones someone chose right now
    // Camera:
    std::shared_ptr<const RgbImage> ownCameraPreview;  // what my camera sees (only while it is on)
    std::shared_ptr<const RgbImage> watchedCamera;     // the newest picture of the camera I watch
    std::string cameraMessage;                         // e.g. a camera problem
    int myCameraWatchers = 0;                          // allowed people watching me right now
    int knownVideoKeys = 0;                            // other people's stream keys I hold (self-test)
};

// The camera settings chosen in the window.
struct CameraSettings {
    bool cameraOn = false;
    std::string devicePath;
    VideoQuality quality;
    std::vector<ParticipantReference> allowedViewers;  // exact people ticked "May see my camera"
    bool operator==(const CameraSettings&) const = default;
};

class CallWorker {
public:
    ~CallWorker();  // waits for the call threads
    // Both take ownership of the password (exact length, in secure memory) and wipe it when done.
    // Only call them while the phase is Idle. The name is shown to the others (cut to 32 bytes).
    void startHosting(std::uint16_t port, SecureBuffer password, const std::string& name);
    void startJoining(const std::string& hostName, std::uint16_t port, SecureBuffer password, const std::string& name);
    void requestHangUp();  // returns at once; the phase becomes Idle when the call has ended
    // For program exit: true once the call threads have finished (or there were none).
    bool waitUntilStopped(std::chrono::milliseconds timeLimit);
    void setMuted(bool muted) { microphoneMuted = muted; }
    // Consent: may others choose which of my microphones they hear? Off by default; takes effect at once.
    void setAllowMicrophoneChoice(bool allow) { allowMicrophoneChoice = allow; }
    // Which of another person's microphones I want to hear (defaultMicrophoneChoice = their default).
    void chooseMicrophone(std::uint8_t ownerParticipantId, std::uint8_t deviceIndex);
    CallStatusSnapshot snapshot();
    // Self-test only: use this list instead of asking the sound server.
    void setMicrophoneSourcesForTest(std::vector<MicrophoneSource> sources);
    // Camera: settings from the window (take effect within a frame) and which camera to watch.
    void setCameraSettings(const CameraSettings& settings);
    void watchCamera(std::uint8_t ownerParticipantId);  // noCameraWatched = stop watching
    // Self-test only: a moving test picture instead of a real camera.
    void useTestCameraForTest() { testCamera = true; }

private:
    void launch(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password, const std::string& name);
    void runSession(bool hosting, std::string hostName, std::uint16_t port, SecureBuffer password);
    std::string runCall(bool hosting, const std::string& hostName, std::uint16_t port, SecureBuffer password,
                        std::unique_ptr<CallSession>& session, std::thread& audioThread, std::thread& videoThread);
    void synchronizeSharing(CallSession& session);
    void synchronizeCamera(CallSession& session);
    void runVideoLoop(CallSession& session);
    void runAudioLoop(CallSession& session);
    void mixAndSendOneFrame(CallSession& session, const VoiceFrame& microphone,
                            const std::array<std::unique_ptr<VoiceFrame>, maximumSharedMicrophones>& extraMicrophones,
                            std::array<std::unique_ptr<VoiceEncoder>, maximumSharedMicrophones>& extraEncoders,
                            VoiceFrame& mixForSpeaker);
    void setStatus(CallPhase phase, const std::string& message);

    std::thread sessionThread;
    std::atomic<bool> stopRequested = false;
    std::atomic<bool> sessionFinished = true;
    std::atomic<bool> microphoneMuted = false;
    std::atomic<bool> allowMicrophoneChoice = false;
    std::atomic<float> microphoneLevel = 0.0f;
    std::mutex statusMutex;
    CallStatusSnapshot status;  // guarded by statusMutex

    std::mutex cameraMutex;  // guards the three members below
    CameraSettings cameraSettings;
    std::uint8_t watchRequest = noCameraWatched;
    bool watchRequestPending = false;
    CameraSettings appliedCameraSettings;  // session thread only
    std::atomic<bool> testCamera = false;

    std::mutex sharingMutex;  // guards the members below
    std::string localName;
    std::vector<std::pair<std::uint8_t, std::uint8_t>> pendingChoices;  // from the window, applied by the session thread
    std::vector<MicrophoneSource> sharedMicrophones;
    std::uint8_t sharedMicrophonesVersion = 0;
    bool microphoneSourcesFixedForTest = false;
    // Session thread only: background microphone listing, so a slow sound server never stalls the call.
    std::future<std::vector<MicrophoneSource>> pendingMicrophoneListing;
    std::chrono::steady_clock::time_point lastMicrophoneListing{};
    bool listedWhileAllowed = false;
};

// Returns an empty string if the password is acceptable, otherwise the reason.
std::string checkPasswordRules(std::size_t passwordLength);
