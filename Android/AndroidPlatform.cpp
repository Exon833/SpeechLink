// SpeechLink - Android glue: entry point, calls into the Java activity, forwarded input.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "Android/AndroidPlatform.hpp"

#include "Functions/DebugLog.hpp"

#include <android_native_app_glue.h>
#include <atomic>
#include <charconv>
#include <cstdlib>
#include <jni.h>
#include <mutex>
#include <shared_mutex>
#include <sodium.h>

namespace {

// Set while the activity runs; detached threads (e.g. an extra microphone stuck in a read) may outlive it,
// so they read these only while holding javaMutex, and the end of the run clears them under it.
std::shared_mutex javaMutex;
android_app* currentApplication = nullptr;  // the newest activity; guarded by javaMutex
// Android may start a new activity before the old one has closed: each glue thread keeps to its own.
thread_local android_app* threadApplication = nullptr;
JavaVM* javaMachine = nullptr;              // guarded by javaMutex
jobject activityObject = nullptr;           // global reference, guarded by javaMutex
struct ActivityMethods {
    jmethodID setTextInputMode, setCallInProgress, hasPermission, requestCameraPermission, displayRotationDegrees, listMicrophones;
} methods{};

std::atomic<int> insetTopPixels = 0, insetBottomPixels = 0;

// Input from the UI thread, taken by the window each frame. Fixed size and wiped: it may hold password text.
std::mutex inputMutex;
std::array<AndroidPlatform::InputEvent, 128> pendingInput;  // guarded by inputMutex
std::size_t pendingInputCount = 0;                         // guarded by inputMutex

void queueInput(std::span<const AndroidPlatform::InputEvent> events) {
    {
        std::lock_guard lock(inputMutex);
        const std::size_t room = pendingInput.size() - pendingInputCount;
        if (events.size() > room) logWarning("Input arrives faster than it is handled; {} event(s) dropped", events.size() - room);
        const std::size_t accepted = std::min(events.size(), room);
        std::copy_n(events.begin(), accepted, pendingInput.begin() + static_cast<std::ptrdiff_t>(pendingInputCount));
        pendingInputCount += accepted;
    }
    std::shared_lock lock(javaMutex);  // the app (and its looper) cannot go away meanwhile
    if (currentApplication != nullptr) ALooper_wake(currentApplication->looper);
}

// A JNI environment for the calling thread; attaches it for the lifetime of this object if needed.
class JavaThread {
public:
    JavaThread() : lock(javaMutex) {
        if (javaMachine == nullptr || activityObject == nullptr) return;
        if (javaMachine->GetEnv(reinterpret_cast<void**>(&environment), JNI_VERSION_1_6) == JNI_EDETACHED) {
            attachedHere = javaMachine->AttachCurrentThread(&environment, nullptr) == JNI_OK;
            if (!attachedHere) environment = nullptr;
        }
    }
    ~JavaThread() {
        if (attachedHere) javaMachine->DetachCurrentThread();
    }
    JavaThread(const JavaThread&) = delete;
    JavaThread& operator=(const JavaThread&) = delete;
    JNIEnv* get() const { return environment; }
    // A Java exception must never stay pending (the next JNI call would abort the process).
    bool failed() const {
        if (!environment->ExceptionCheck()) return false;
        environment->ExceptionDescribe();
        environment->ExceptionClear();
        return true;
    }

private:
    std::shared_lock<std::shared_mutex> lock;  // keeps the activity's references valid during the call
    JNIEnv* environment = nullptr;
    bool attachedHere = false;
};

void handleCommand(android_app*, std::int32_t command) {
    if (command == APP_CMD_INIT_WINDOW) logDebug("Android window ready");
    if (command == APP_CMD_TERM_WINDOW) logDebug("Android window gone (app in the background)");
}

}  // namespace

namespace AndroidPlatform {

// On a glue thread, its own activity (valid until that thread ends the run); elsewhere only for checks.
android_app* application() {
    if (threadApplication != nullptr) return threadApplication;
    std::shared_lock lock(javaMutex);
    return currentApplication;
}

bool processLifecycleEvents(int timeoutMilliseconds) {
    android_app* app = application();
    if (app == nullptr) return true;
    int waitMilliseconds = timeoutMilliseconds;
    while (true) {
        android_poll_source* source = nullptr;
        const int result = ALooper_pollOnce(waitMilliseconds, nullptr, nullptr, reinterpret_cast<void**>(&source));
        if (result < 0) break;  // timeout, wake-up (input arrived) or error
        if (source != nullptr) source->process(app, source);
        waitMilliseconds = 0;
    }
    return app->destroyRequested != 0;
}

void insets(int& topPixels, int& bottomPixels) {
    topPixels = insetTopPixels;
    bottomPixels = insetBottomPixels;
}

bool hasPermission(const char* permissionName) {
    JavaThread java;
    if (java.get() == nullptr) return false;
    jstring name = java.get()->NewStringUTF(permissionName);
    const bool granted = name != nullptr && java.get()->CallBooleanMethod(activityObject, methods.hasPermission, name) == JNI_TRUE;
    const bool failed = java.failed();
    java.get()->DeleteLocalRef(name);
    return granted && !failed;
}

void requestCameraPermission() {
    JavaThread java;
    if (java.get() == nullptr) return;
    java.get()->CallVoidMethod(activityObject, methods.requestCameraPermission);
    java.failed();
}

void setTextInputMode(int mode) {
    JavaThread java;
    if (java.get() == nullptr) return;
    java.get()->CallVoidMethod(activityObject, methods.setTextInputMode, static_cast<jint>(mode));
    java.failed();
}

void setCallInProgress(bool inCall) {
    JavaThread java;
    if (java.get() == nullptr) return;
    java.get()->CallVoidMethod(activityObject, methods.setCallInProgress, static_cast<jboolean>(inCall));
    java.failed();
}

int displayRotationDegrees() {
    JavaThread java;
    if (java.get() == nullptr) return 0;
    const jint degrees = java.get()->CallIntMethod(activityObject, methods.displayRotationDegrees);
    if (java.failed()) return 0;
    return (degrees == 90 || degrees == 180 || degrees == 270) ? degrees : 0;
}

std::vector<MicrophoneEntry> listMicrophones() {
    std::vector<MicrophoneEntry> microphones;
    JavaThread java;
    if (java.get() == nullptr) return microphones;
    JNIEnv* environment = java.get();
    auto entries = static_cast<jobjectArray>(environment->CallObjectMethod(activityObject, methods.listMicrophones));
    if (java.failed() || entries == nullptr) return microphones;
    const jsize count = environment->GetArrayLength(entries);
    for (jsize index = 0; index < count; ++index) {
        auto entry = static_cast<jstring>(environment->GetObjectArrayElement(entries, index));
        if (entry == nullptr) continue;
        // Java gives "modified UTF-8"; descriptions are checked again before they are sent to anyone.
        const char* characters = environment->GetStringUTFChars(entry, nullptr);
        if (characters == nullptr) java.failed();  // out of memory: skip this entry
        if (characters != nullptr) {
            const std::string_view text(characters);
            const std::size_t newline = text.find('\n');
            int deviceId = 0;
            const auto [end, error] = std::from_chars(text.data(), text.data() + std::min(newline, text.size()), deviceId);
            if (newline != std::string_view::npos && error == std::errc() && end == text.data() + newline && deviceId > 0) {
                microphones.push_back({deviceId, std::string(text.substr(newline + 1))});
            }
            environment->ReleaseStringUTFChars(entry, characters);
        }
        environment->DeleteLocalRef(entry);
    }
    environment->DeleteLocalRef(entries);
    return microphones;
}

std::size_t takeInputEvents(std::span<InputEvent> destination) {
    std::lock_guard lock(inputMutex);
    const std::size_t taken = std::min(destination.size(), pendingInputCount);
    std::copy_n(pendingInput.begin(), taken, destination.begin());
    std::move(pendingInput.begin() + static_cast<std::ptrdiff_t>(taken),
              pendingInput.begin() + static_cast<std::ptrdiff_t>(pendingInputCount), pendingInput.begin());
    pendingInputCount -= taken;
    sodium_memzero(pendingInput.data() + pendingInputCount, (pendingInput.size() - pendingInputCount) * sizeof(InputEvent));
    return taken;
}

}  // namespace AndroidPlatform

// ---- Called by the Java activity on its UI thread ----

extern "C" JNIEXPORT void JNICALL Java_org_speechlink_SpeechLinkActivity_nativeTouch(JNIEnv*, jclass, jint action, jfloat x, jfloat y) {
    AndroidPlatform::InputEvent event;
    event.kind = AndroidPlatform::InputEvent::Kind::Touch;
    event.touchAction = action;
    event.x = x;
    event.y = y;
    queueInput({&event, 1});
}

extern "C" JNIEXPORT void JNICALL Java_org_speechlink_SpeechLinkActivity_nativeText(JNIEnv* environment, jclass, jbyteArray utf8) {
    if (utf8 == nullptr) return;
    std::array<char, 1024> bytes{};
    const jsize length = std::min<jsize>(environment->GetArrayLength(utf8), static_cast<jsize>(bytes.size()));
    environment->GetByteArrayRegion(utf8, 0, length, reinterpret_cast<jbyte*>(bytes.data()));
    std::array<AndroidPlatform::InputEvent, 24> events{};  // 24 * 48 bytes: room for the whole 1024 bytes
    const std::size_t count = AndroidPlatform::textToInputEvents({bytes.data(), static_cast<std::size_t>(length)}, events);
    queueInput({events.data(), count});
    sodium_memzero(bytes.data(), bytes.size());
    sodium_memzero(events.data(), sizeof events);
}

extern "C" JNIEXPORT void JNICALL Java_org_speechlink_SpeechLinkActivity_nativeKey(JNIEnv*, jclass, jint key, jint count) {
    using Kind = AndroidPlatform::InputEvent::Kind;
    AndroidPlatform::InputEvent event;
    if (key == 0) {
        event.kind = Kind::Backspace;
        event.count = std::clamp<jint>(count, 0, 256);  // a text field holds at most 256 bytes
    } else {
        event.kind = key == 1 ? Kind::Enter : Kind::Tab;
    }
    queueInput({&event, 1});
}

extern "C" JNIEXPORT void JNICALL Java_org_speechlink_SpeechLinkActivity_nativeInsets(JNIEnv*, jclass, jint top, jint bottom) {
    insetTopPixels = std::max(0, top);
    insetBottomPixels = std::max(0, bottom);
    std::shared_lock lock(javaMutex);
    if (currentApplication != nullptr) ALooper_wake(currentApplication->looper);
}

// ---- Running the program (from android_main, which native_app_glue runs on its own thread) ----

void AndroidPlatform::runWithActivity(android_app* app, int (*program)()) {
    JNIEnv* environment = nullptr;
    app->activity->vm->AttachCurrentThread(&environment, nullptr);
    jobject activity = environment->NewGlobalRef(app->activity->clazz);
    if (activity == nullptr) {
        logError("Cannot hold on to the Java activity");
        std::_Exit(1);
    }
    jclass activityClass = environment->GetObjectClass(activity);
    methods = {environment->GetMethodID(activityClass, "setTextInputMode", "(I)V"),
               environment->GetMethodID(activityClass, "setCallInProgress", "(Z)V"),
               environment->GetMethodID(activityClass, "hasPermission", "(Ljava/lang/String;)Z"),
               environment->GetMethodID(activityClass, "requestCameraPermission", "()V"),
               environment->GetMethodID(activityClass, "displayRotationDegrees", "()I"),
               environment->GetMethodID(activityClass, "listMicrophones", "()[Ljava/lang/String;")};
    environment->DeleteLocalRef(activityClass);
    if (environment->ExceptionCheck() || methods.listMicrophones == nullptr) {
        environment->ExceptionClear();
        logError("The Java activity does not match this library");
        std::_Exit(1);
    }
    // The debug log goes to logcat and to files/speechlink/speechlink.log in the app's private storage.
    setenv("XDG_STATE_HOME", app->activity->internalDataPath, 1);
    app->onAppCmd = handleCommand;
    threadApplication = app;
    {
        std::unique_lock lock(javaMutex);
        javaMachine = app->activity->vm;
        activityObject = activity;
        currentApplication = app;
    }
    const int result = program();
    logInfo("SpeechLink finished ({})", result);
    if (!app->destroyRequested) {  // ended by itself (an error): close the activity properly
        ANativeActivity_finish(app->activity);
        while (!AndroidPlatform::processLifecycleEvents(1000)) {}
    }
    {
        std::unique_lock lock(javaMutex);  // waits for Java calls still running on other threads
        if (currentApplication == app) {   // not if a newer activity has taken over meanwhile
            currentApplication = nullptr;
            activityObject = nullptr;
            javaMachine = nullptr;
        }
    }
    threadApplication = nullptr;
    environment->DeleteGlobalRef(activity);
    app->activity->vm->DetachCurrentThread();
}
