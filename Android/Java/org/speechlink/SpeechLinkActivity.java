// SpeechLink - the Android activity. SPDX-License-Identifier: GPL-3.0-or-later
//
// The program itself (drawing, calls, audio, camera) is C++ in libspeechlink.so, started by NativeActivity.
// This class only does what needs Java: it forwards touches and typing to the C++ code, offers the
// on-screen keyboard (with the password flags, so the keyboard never learns or suggests a password),
// asks for permissions, lists microphones, and routes call audio. It draws nothing.
package org.speechlink;

import android.Manifest;
import android.app.NativeActivity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;

public class SpeechLinkActivity extends NativeActivity {
    static {
        System.loadLibrary("speechlink");  // so the native methods below are found (NativeActivity reuses the loaded library)
    }

    // Implemented in Android/AndroidPlatform.cpp.
    static native void nativeTouch(int action, float x, float y);
    static native void nativeText(byte[] utf8);
    static native void nativeKey(int key, int count);
    static native void nativeInsets(int top, int bottom);
    static final int KEY_BACKSPACE = 0, KEY_ENTER = 1, KEY_TAB = 2;
    // Keep in step with TextInputKind in UI/Window.hpp.
    static final int INPUT_NONE = 0, INPUT_TEXT = 1, INPUT_NUMBER = 2, INPUT_PASSWORD = 3;

    private TextInputView textInputView;
    private boolean callInProgress;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // NativeActivity reads input itself, which cannot receive text from on-screen keyboards; let it
        // come through the view hierarchy (dispatchTouchEvent, dispatchKeyEvent, TextInputView) instead.
        getWindow().takeInputQueue(null);
        // The app switcher shows no picture of the call (video, names, addresses); screenshots stay possible.
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false);
        textInputView = new TextInputView(this);
        addContentView(textInputView, new ViewGroup.LayoutParams(1, 1));
        setVolumeControlStream(AudioManager.STREAM_VOICE_CALL);
        getWindow().getDecorView().setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View view, WindowInsets insets) {
                if (Build.VERSION.SDK_INT >= 30) {
                    android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    android.graphics.Insets keyboard = insets.getInsets(WindowInsets.Type.ime());
                    nativeInsets(bars.top, Math.max(bars.bottom, keyboard.bottom));
                } else {
                    nativeInsets(insets.getSystemWindowInsetTop(), insets.getSystemWindowInsetBottom());
                }
                return insets;
            }
        });
        ArrayList<String> wanted = new ArrayList<>();
        wanted.add(Manifest.permission.RECORD_AUDIO);
        if (Build.VERSION.SDK_INT >= 33) wanted.add(Manifest.permission.POST_NOTIFICATIONS);  // the "call in progress" notice
        if (Build.VERSION.SDK_INT >= 37) wanted.add(LOCAL_NETWORK);
        requestPermissions(wanted.toArray(new String[0]), 1);
    }

    // Android 17 blocks sending to devices on the same network (EPERM) without this permission.
    private static final String LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK";

    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        // A tap through another app's window could trick the person into a consent (camera, microphones):
        // ignored, as Android's own permission screens do.
        int obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED | (Build.VERSION.SDK_INT >= 29 ? MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED : 0);
        if ((event.getFlags() & obscured) != 0) return true;
        nativeTouch(event.getActionMasked(), event.getX(), event.getY());  // the first finger only
        return true;
    }

    @Override
    protected void onDestroy() {
        if (callInProgress) endCallState();  // the C++ code may not get to say so (closed by Android, or an error)
        super.onDestroy();
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        int code = event.getKeyCode();
        if (code == KeyEvent.KEYCODE_BACK && Build.VERSION.SDK_INT < 31) {
            // Older Android closes the activity on Back, which would end the call; newer ones keep it.
            if (event.getAction() == KeyEvent.ACTION_UP) moveTaskToBack(true);
            return true;
        }
        if (event.getAction() == KeyEvent.ACTION_MULTIPLE && code == KeyEvent.KEYCODE_UNKNOWN && event.getCharacters() != null) {
            sendText(event.getCharacters());
            return true;
        }
        if (event.getAction() != KeyEvent.ACTION_DOWN) return super.dispatchKeyEvent(event);
        if (code == KeyEvent.KEYCODE_DEL) {
            nativeKey(KEY_BACKSPACE, 1);
        } else if (code == KeyEvent.KEYCODE_ENTER || code == KeyEvent.KEYCODE_NUMPAD_ENTER) {
            nativeKey(KEY_ENTER, 0);
        } else if (code == KeyEvent.KEYCODE_TAB) {
            nativeKey(KEY_TAB, 0);
        } else {
            int character = event.getUnicodeChar();
            if (character <= 0 || (character & KeyCharacterMap.COMBINING_ACCENT) != 0) return super.dispatchKeyEvent(event);
            sendText(new String(Character.toChars(character)));
        }
        return true;
    }

    static void sendText(CharSequence text) {
        byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
        nativeText(bytes);
        Arrays.fill(bytes, (byte) 0);  // may be password characters (the String itself cannot be wiped)
    }

    // ---- Called from C++ (any thread) ----

    public void setTextInputMode(final int mode) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                InputMethodManager keyboard = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
                // Focusable only while a field wants typing: otherwise Android shows the keyboard by itself at start.
                textInputView.setFocusable(mode != INPUT_NONE);
                textInputView.setFocusableInTouchMode(mode != INPUT_NONE);
                if (mode == INPUT_NONE) {
                    keyboard.hideSoftInputFromWindow(textInputView.getWindowToken(), 0);
                    textInputView.clearFocus();
                    return;
                }
                textInputView.mode = mode;
                textInputView.requestFocus();
                keyboard.restartInput(textInputView);
                keyboard.showSoftInput(textInputView, 0);
            }
        });
    }

    public boolean hasPermission(String permission) {
        return checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }

    public void requestCameraPermission() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                requestPermissions(new String[] {Manifest.permission.CAMERA}, 2);
            }
        });
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        if (callInProgress) startForegroundService(new Intent(this, CallService.class));  // claims the newly allowed camera too
    }

    public int displayRotationDegrees() {
        android.view.Display display = Build.VERSION.SDK_INT >= 30 ? getDisplay() : getWindowManager().getDefaultDisplay();
        return display == null ? 0 : display.getRotation() * 90;
    }

    // Each entry: the device id (for AAudio), a newline, and a description shown to the others.
    // Only real microphones: never REMOTE_SUBMIX (a recording of what this phone plays), the phone line,
    // radio tuners or echo-reference signals.
    public String[] listMicrophones() {
        AudioManager audio = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
        ArrayList<String> microphones = new ArrayList<>();
        for (AudioDeviceInfo device : audio.getDevices(AudioManager.GET_DEVICES_INPUTS)) {
            String kind;
            switch (device.getType()) {
                case AudioDeviceInfo.TYPE_BUILTIN_MIC: kind = "Built-in microphone"; break;
                case AudioDeviceInfo.TYPE_WIRED_HEADSET: kind = "Headset microphone"; break;
                case AudioDeviceInfo.TYPE_USB_DEVICE: case AudioDeviceInfo.TYPE_USB_ACCESSORY:
                case AudioDeviceInfo.TYPE_USB_HEADSET: kind = "USB microphone"; break;
                case AudioDeviceInfo.TYPE_BLUETOOTH_SCO: case AudioDeviceInfo.TYPE_BLE_HEADSET: kind = "Bluetooth microphone"; break;
                case AudioDeviceInfo.TYPE_LINE_ANALOG: case AudioDeviceInfo.TYPE_LINE_DIGITAL: kind = "Line input"; break;
                default: continue;
            }
            String detail = device.getType() == AudioDeviceInfo.TYPE_BUILTIN_MIC ? device.getAddress()
                                                                                  : String.valueOf(device.getProductName());
            microphones.add(device.getId() + "\n" + kind + (detail == null || detail.isEmpty() ? "" : " (" + detail + ")"));
        }
        return microphones.toArray(new String[0]);
    }

    // During a call: a foreground service keeps the microphone (and camera) working while the app is in
    // the background, and the sound goes to a headset if one is connected, otherwise to the loudspeaker.
    public void setCallInProgress(final boolean inCall) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                callInProgress = inCall;
                AudioManager audio = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
                Intent service = new Intent(SpeechLinkActivity.this, CallService.class);
                if (inCall) {
                    if (Build.VERSION.SDK_INT >= 37 && !hasPermission(LOCAL_NETWORK)) requestPermissions(new String[] {LOCAL_NETWORK}, 3);
                    startForegroundService(service);
                    audio.setMode(AudioManager.MODE_IN_COMMUNICATION);
                    routeCallAudio(audio);
                } else {
                    endCallState();
                }
            }
        });
    }

    private void endCallState() {
        callInProgress = false;
        AudioManager audio = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
        stopService(new Intent(this, CallService.class));
        if (Build.VERSION.SDK_INT >= 31) audio.clearCommunicationDevice(); else audio.setSpeakerphoneOn(false);
        audio.setMode(AudioManager.MODE_NORMAL);
    }

    private static boolean isHeadset(int type) {
        return type == AudioDeviceInfo.TYPE_WIRED_HEADSET || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
            || type == AudioDeviceInfo.TYPE_USB_HEADSET || type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
            || type == AudioDeviceInfo.TYPE_BLE_HEADSET;
    }

    private static void routeCallAudio(AudioManager audio) {
        if (Build.VERSION.SDK_INT >= 31) {
            AudioDeviceInfo speaker = null, headset = null;
            for (AudioDeviceInfo device : audio.getAvailableCommunicationDevices()) {
                if (isHeadset(device.getType()) && headset == null) headset = device;
                if (device.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) speaker = device;
            }
            AudioDeviceInfo chosen = headset != null ? headset : speaker;
            if (chosen != null) audio.setCommunicationDevice(chosen);
        } else {
            boolean headset = false;
            for (AudioDeviceInfo device : audio.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) headset |= isHeadset(device.getType());
            audio.setSpeakerphoneOn(!headset);
        }
    }

    // An invisible view that the on-screen keyboard types into. Its input connection keeps no text:
    // each character goes straight to the C++ text field (which keeps passwords in locked, wiped memory).
    static final class TextInputView extends View {
        int mode = INPUT_TEXT;
        private int composingCharacters;  // text the keyboard may still replace (the word being typed)

        TextInputView(Context context) {
            super(context);
            setFocusable(false);  // see setTextInputMode
            // Typed text (the password) is never offered to autofill services or to content capture.
            setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
            if (Build.VERSION.SDK_INT >= 30) setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
        }

        @Override
        public boolean onCheckIsTextEditor() {
            return true;
        }

        @Override
        public InputConnection onCreateInputConnection(EditorInfo info) {
            composingCharacters = 0;
            switch (mode) {
                case INPUT_PASSWORD: info.inputType = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD; break;
                case INPUT_NUMBER: info.inputType = InputType.TYPE_CLASS_NUMBER; break;
                default: info.inputType = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS; break;
            }
            info.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN | EditorInfo.IME_FLAG_NO_EXTRACT_UI
                | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                | (mode == INPUT_PASSWORD ? EditorInfo.IME_ACTION_GO : EditorInfo.IME_ACTION_NEXT);
            return new BaseInputConnection(this, false) {
                private void replaceComposing(CharSequence text) {
                    if (composingCharacters > 0) nativeKey(KEY_BACKSPACE, composingCharacters);
                    if (text.length() > 0) sendText(text);
                }

                @Override
                public boolean commitText(CharSequence text, int newCursorPosition) {
                    replaceComposing(text);
                    composingCharacters = 0;
                    return true;
                }

                @Override
                public boolean setComposingText(CharSequence text, int newCursorPosition) {
                    replaceComposing(text);
                    composingCharacters = text.toString().codePointCount(0, text.length());
                    return true;
                }

                @Override
                public boolean finishComposingText() {
                    composingCharacters = 0;
                    return true;
                }

                @Override
                public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                    if (beforeLength > 0) nativeKey(KEY_BACKSPACE, beforeLength);
                    return true;
                }

                @Override
                public boolean performEditorAction(int action) {
                    nativeKey(action == EditorInfo.IME_ACTION_NEXT ? KEY_TAB : KEY_ENTER, 0);
                    return true;
                }
            };
        }
    }
}
