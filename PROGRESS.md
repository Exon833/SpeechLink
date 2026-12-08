# SpeechLink progress

## 2026-12-07

**Requirements (from the user):** C++ GUI app (no Qt/GTK), host or join, encrypted voice by the strongest
current standards, password required, find and fix vulnerabilities while building. Later added: GPLv3,
AppImage, publish to GitHub; several people must be able to join one host.

**Research done before coding:** CPace vs OPAQUE (chose CPace: one shared password, no user database),
libsodium 1.0.22 X-Wing KEM, RFC 6562 (VBR length leaks → hard CBR), Xlib software rendering approaches.
CPace implemented from draft-irtf-cfrg-cpace-21 and checked against its Appendix B.3 test vectors.

**Done**
- [x] Build setup: CMake, hardening flags, debug always on, ASan/UBSan option, clang libFuzzer option
- [x] Functions: DebugLog (stderr + ~/.local/state/speechlink/speechlink.log), SecureBuffer (sodium_malloc), no core dumps
- [x] Crypto: CPace + Argon2id + X-Wing + HKDF handshake, check code, ChaCha20-Poly1305 channel, replay window, key ratchet
- [x] Network: dual-stack UDP, group-call session (host + up to 15), join throttling and exponential slowdown
- [x] Audio: PortAudio blocking I/O, Opus hard CBR 32 kbit/s, jitter buffer + loss concealment, host-side mixing
- [x] UI: Xlib window, double buffering, immediate-mode widgets, UTF-8 input via XIM, participant list with check codes
- [x] Self-test: CPace vectors, handshake, tampering, replay, ratchet, Opus constant size, loopback group call (all pass)
- [x] ASan/UBSan self-test clean; fuzzing (library instrumented, 264 edges) clean
- [x] Vulnerabilities found and fixed while building:
  - Restarting a join from the same address dodged the failed-join counter (unlimited guessing) → counted as failure
  - First voice packet after a lost confirm was dropped → now played

- [x] Independent security review + C++ review (round 1), all findings fixed:
  - Return-address cookies (no work for spoofed sources), handshakes moved to their own thread, Argon2id 256 MiB
  - Failures counted at answer time, per-address (/64) slowdown with decay, 100 failed joins/hour cap, UI warning
  - Packet processing capped per round, throttled refusal logging, joiner not cancelable by a forged reply
  - Call threads catch all exceptions; hang-up and cancel never block the window; exit waits at most 3 s
  - Dead audio device no longer spins the CPU; pipewire/pulse preferred (default had picked raw HDMI output)
  - Typed text kept in a wiped fixed buffer; X error handlers; log file created 0600; old epoch key wiped after ~5 s
- [x] Security re-review (round 2) of the rewritten host code, all findings fixed
- [x] Self-test: 66 checks incl. cookie flow and two real CallWorkers end to end; ASan/UBSan/LSan clean; fuzzing clean
- [ ] Interactive GUI click-through (automated clicking is blocked by GNOME Wayland; needs a human)

- [x] AppImage built (Packaging/build-appimage.sh) with the type2 runtime (SHA-256 checked against GitHub's
      published digest); smoke-tested: starts, opens the window, uses its bundled libraries
- [x] Published: https://github.com/Exon833/SpeechLink (public, GPL-3.0-or-later), release v1.0.0 with
      SpeechLink-x86_64.AppImage and SHA256SUMS. Commits use the GitHub no-reply address.

- [x] Portable AppImage (glibc 2.35+): `.github/workflows/appimage.yml` builds in an ubuntu:22.04 container
      with GCC 13 (toolchain PPA; std::format needs 13), libsodium 1.0.22 (tarball SHA-256 pinned after checking
      its minisign signature) and PortAudio 19.7.0 built without JACK (the distribution's needs libjack.so.0).
      libstdc++/libgcc are linked statically instead of bundled, so host ALSA plugins keep the host's newer
      libstdc++. CI fails if any GLIBC symbol is newer than 2.35, then starts the AppImage on Ubuntu 22.04,
      Debian 12, Fedora and Arch. Runs on PRs, manual dispatch and `v*` tags (tags attach it to the release).
      Research: AppImage best practices (build on the oldest target), AppImage FUSE docs (extract-and-run in containers).
      First CI build found a missing `#include <algorithm>` in UI/Window.cpp (newer libstdc++ hid it) → fixed.
      Verified on the CI artifact: `objdump -T` newest GLIBC_2.35 (binary), 2.34/2.33/2.29 (bundled libs), no GLIBCXX.
      CI also installs libpulse-dev (build) and the libpulse runtime (start-up tests) for the microphone feature.

## 2026-12-07 (later): names and choosing someone's microphone

**Request:** add a username, and let a listener choose which of another person's microphones they hear
(or their default), only when that person allows it. Decisions with the user: listeners pick among the
other person's devices just for themselves; consent is one checkbox, off by default.

- [x] Research: PortAudio cannot pick PipeWire/Pulse sources by name → libpulse (async listing,
      pa_simple recording); monitor sources excluded
- [x] Network/CallMessages: fixed-size control messages (profile, devices, roster, choice, demand),
      strict validation incl. UTF-8, control and bidi-override characters
- [x] Network/CallSessionSharing: consent checked when a choice arrives, whenever demand is computed,
      and on the owner's computer before recording; revoking or changing the list drops old choices;
      ids of people who left are forgotten; control messages at a fixed 10 per second per peer
- [x] Functions/CallWorker: background microphone listing (every 15 s while allowed), extra recordings only
      for chosen microphones, per-listener mixes on the host, fallback to the default while a stream starts
- [x] UI: name field, consent checkbox, "Hear:" button per participant, "Someone is listening to your: ...",
      UTF-8 text drawing (XFontSet)
- [x] Tests: message round trips and rejections, real microphone listing/recording, a crafted choice the host
      never allowed is ignored, end-to-end consent on/off in both directions; ASan/UBSan/LSan clean
- [x] Security review of the feature (no consent bypass found); all findings fixed:
  - Choices could bind to a newcomer on a reused participant id (roster trimmed at 64 messages) → per-join
    generation in RosterEntry/ChooseMicrophone, untrimmed full cycle plus a separate urgent queue, joins/leaves/
    profile changes announced at once
  - Stopping a recording could block the audio thread on a stuck device → capture state shared, never joined
  - Stale demand after a quick consent off/on → cleared on change; recording only when the list version matches
  - Zero-width/BOM/tag characters and names imitating "Host"/"Participant N" refused; `.monitor` names skipped,
    internal device names never used as a fallback; malformed-message logging throttled
- [x] Found while testing the fixes: a routine "consent off" profile re-queued an urgent demand every cycle and
      starved the roster (names arrived late) → only real changes count, and at most 3 urgent messages in a row
- [x] Found while testing: an earlier test wrote its UTF-8 test strings as the wrong characters (escaping), so
      bidi/surrogate checks passed for the wrong reason → rewritten with raw strings, now really tested
- [x] 92 self-test checks pass 5/5 runs; ASan/UBSan/LSan clean; fuzzing incl. control messages (417 edges) clean

## 2026-12-07 (evening): visual inspection, scrolling and JetBrains Mono

- [x] Visual inspection agent: round radio buttons, row meter/button overlap, "and N more" over the footer,
      readable red text (new DangerText colour), redraw storm fixed (880 → 20 frames/s via no graphics exposures)
- [x] Participant list scrolls with the mouse wheel when the call does not fit ("N above, N below")
- [x] JetBrains Mono (OFL 1.1, from the Arch ttf-jetbrains-mono 2.304 package) bundled in UI/Fonts/ and compiled
      into the program by CMake (UI/Fonts/EmbedFile.cmake); OFL.txt installed and shipped in the AppImage
- [x] Own TrueType renderer (UI/FontRenderer): bounds-checked table reading incl. composite glyphs, signed-area
      accumulation rasterizer (font-rs method); window now draws into its own pixel buffer (XPutImage per frame)
      with anti-aliased circles; 13⅓ px so every character is exactly 8 px wide
- [x] Tests: font loads, exact advance, smooth edges, composite accents, missing-character box, UTF-8 decoding,
      200 randomly damaged fonts without a crash; fuzzer gained a font-patching mode

## 2026-12-08: release v1.1.0

- [x] Built the AppImage locally on Arch (user's choice; needs glibc 2.43+), runtime checksum re-verified,
      self-test passed during the build, smoke-tested (window, embedded font, bundled libs, OFL.txt included)
- [x] Published https://github.com/Exon833/SpeechLink/releases/tag/v1.1.0 (tag on df53ae1) with
      SpeechLink-x86_64.AppImage and SHA256SUMS; GitHub's asset digest matches the tested file

## 2026-12-08: camera

**Request:** let users open their camera. Decisions with the user: only people the owner picks may watch;
one camera watched at a time; the sender chooses resolution and frame rate; wider window with a video panel.

- [x] Video/CameraCapture: V4L2 mmap streaming, YUYV, opened only while "Camera on" and in a call
- [x] Video/VideoCodec: VP8 real-time (CBR, no look-ahead, error resilient, key frame every 3 s)
- [x] Network/VideoTransport: fixed 1024-byte video packets, constant-rate pacer with padding, strict reassembly,
      no decoding after a loss until a key frame (key frames requested, at most once a second)
- [x] SecureChannel: second fixed packet size (0x11) sharing the counter, ratchet and replay window
- [x] Network/CallSessionVideo: per-person permissions tied to (id, join generation); host forwards only to allowed
      watching viewers; owner sends only while VideoDemand > 0; per-sender video rate limit
- [x] UI: 980 px window with camera panel; "May see my camera" and "Watch camera" per participant
- [x] Tests: transport, pacer, codec, camera listing, end to end (no permission → nothing; allowed → picture; revoke)
- [x] Security review (no way found for an unpicked person to watch); all findings fixed: window keeps exact people
      (id + join generation) instead of ids; VP8 picture size checked before decoding (max 1920); host forwards
      after releasing the lock; reassembler resynchronizes on big frame-number jumps; revoke sent twice; 16-bit
      join generations; camera buffer and odd-width bounds; no key frame requests for unauthorized watching
- [x] 119 self-test checks pass (twice); ASan/UBSan/LSan clean; fuzzing incl. a video mode (1487 edges) clean

## 2026-12-08: video hidden from the host

**Request:** even the host must not be able to see relayed video.
- [x] Crypto/VideoEndToEnd: per-call X25519 key pairs, owner/viewer pair keys, random stream key per owner
      (XChaCha20-Poly1305 per frame, metadata authenticated), wrapped per allowed viewer; new key on every
      permission change; 6-character video code from both public keys to detect a host in the middle
- [x] Keys travel in Profile/RosterEntry; StreamKey messages relayed by the host, which cannot open them
- [x] UI: video code per person and an accurate note; README updated
- [x] Crypto review: passive host confirmed unable to see video; active-host detection hardened: 100-bit
      (20-character) code instead of 30 bits (birthday search by the host), public keys pinned on first sight
      (change = distrusted, new stream key, red warning), wraps bound to owner/viewer/direction, 32-bit key
      epochs that only grow (replays ignored), frames must move forward
- [x] Tests: key agreement, code equality and MITM change, wrapping, tampering; three-person call where the
      host relays Ana's video to Bo but holds no key and shows nothing; ASan/UBSan/LSan clean

**Next**
- [ ] Interactive GUI click-through by a human (see above)

## 2026-12-08: Android app

**Request:** an Android version with exactly the same features as Linux (rule: both platforms always match),
tested on a phone (Android 17, arm64) and calling the Linux app.

- [x] Toolchain: SDK platform 37, build-tools 36.0.0, NDK 28.2 (sdkmanager-verified); libsodium 1.0.22 (minisign
      signature checked), Opus 1.6.1 (Xiph SHA-256), libvpx 1.17.0 (archive commit = official tag) cross-compiled
      by Android/build-dependencies.sh with pinned SHA-256; APK by Android/build-apk.sh (CMake + NDK, javac, d8,
      aapt2, jar, zipalign -P 16, apksigner; no Gradle)
- [x] Window: drawing split from the platform (UI/Window.cpp shared, UI/WindowX11.cpp, UI/WindowAndroid.cpp).
      Layout units are scaled to the screen with the font rendered at the real size (sharp); portrait screens
      show the same controls as one page (camera panel under the people), dragged to scroll, tap = click;
      drawing stays clear of status bar, navigation bar and keyboard (window insets)
- [x] Keyboard: invisible Java view with an InputConnection (password field marked as password, no
      suggestions or learning); composing text replaced via backspaces; key events from hardware keyboards
      and `adb input`; batches keep backspace/text/focus order; focusable only while a field wants typing
- [x] Audio: AAudio (voice-communication preset and usage); microphones listed via AudioManager (real
      microphones only, never remote submix / echo reference / telephony / tuners); extra microphones opened
      by device id; streams reopened when Android reroutes them (call start, headset)
- [x] Camera: NDK Camera2 + AImageReader YUV_420_888; `convertCameraPlanesToI420` turns pictures upright
      (sensor and screen rotation), crops to fill, validates every stride; frame rate limited to the choice;
      permission asked when the camera is first turned on
- [x] Android glue: permissions (microphone, notifications, Android 17 local network, camera on demand);
      foreground service while in a call (microphone, and camera once allowed); call audio on loudspeaker
      or headset; debug log to logcat + private file; no backups
- [x] Found on the phone and fixed in shared code: libc++ formats a `char[N]` with all N bytes, so every
      address text carried NUL bytes (fixed with `std::string_view`); a stale picture of someone who left
      stayed in the camera area (now only shown while watching someone); README said 10-character passwords
- [x] Self-test: 141 checks on Linux (also clean under ASan/UBSan/LSan), 139 + 1 skip on the phone (microphone
      listing needs the Java activity, checked in a real call instead); new checks for camera planes, keyboard
      text (incl. broken UTF-8), address text. Fuzzer: new camera-plane and keyboard-text modes; 4 x 10 min +
      4 x 3 min (about 1.07 million inputs, 1585 edges) without findings
- [x] Independent security review of the Android code: no critical/high. Fixed: taps through other apps'
      overlays ignored (tapjacking of consents); call service and audio mode reset in onDestroy; app hidden
      in Recents (screenshots still allowed, as on Linux); keyboard view excluded from autofill and content
      capture; teardown races (app pointer, JNI globals) under a shared mutex; JNI local-reference leaks;
      broken UTF-8 never reaches a field; touch coordinates clamped; debug keystore 0600 and its password
      passed by environment, never on a command line. Kept on purpose: full debug log in logcat (debugging
      always on; only adb/system can read it), microphone product names shared only after opt-in (as on Linux),
      SHA-256 pins instead of signature checks at build time (stricter)
- [x] Found while testing teardown: Android may start a new activity before the old one has closed; the old
      glue thread then used the new activity (its window and close flag) and never finished. Each glue thread
      now keeps to its own activity; the old call ends and the service stops within a second
- [x] Real calls over Wi-Fi between this PC (CallWorker test peer, muted, test picture) and the phone, both
      directions: check codes and video codes equal on both screens; phone mic levels and its 2 microphones
      seen on Linux; Linux chose the phone's back microphone and the phone chose the PC's USB audio interface; Linux
      test picture shown on the phone; phone back camera (user consented) received on Linux at 320x240;
      call continues in the background (foreground service, real mic levels); hang up stops the service;
      speaker reopened when the call's audio route switched (AAUDIO_ERROR_DISCONNECTED, found when hosting)

**Not verified / left**
- [ ] The private log file on the phone (the app is not debuggable, so `run-as` cannot read it; logcat works)
- [ ] Front camera and a turned (landscape) phone: only the back camera in portrait was tried
- [ ] Linux window pixel-identical after the drawing split: reasoned (scale 1 maps every coordinate to itself),
      not compared with screenshots (no Xvfb/xwd on this machine)
- [ ] App icon: none yet (Android's default); the project does not generate artwork

## 2026-12-07 (evening): visual inspection of every screen state
- [x] Screenshots of idle host/join, form errors, connecting, ending, in-call host/joiner, long names,
      15 participants, paused joins (scratch preview with fake data + two real instances on 127.0.0.1)
- [x] Radio buttons were square like the checkbox → round (new `AppWindow::fillEllipse`/`outlineEllipse`)
- [x] Participant row: level meter ran under the "Hear:" button and touched "Default microphone only" → moved right
- [x] "and N more not shown" could be drawn on top of the footer → space reserved for it
- [x] Red error/warning text was 4.0:1 contrast → new `DangerText` colour (5.9:1)
- [x] Without a Unicode core font (this machine has only `fixed`, ISO8859-1) non-Latin names showed as random
      Latin letters → shown as '?' plus one warning in the log
- [x] Event loop redrew ~880 times a second (NoExpose event after every XCopyArea) → graphics exposures off, 20/s
