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

**Next**
- [ ] Interactive GUI click-through by a human (see above)
