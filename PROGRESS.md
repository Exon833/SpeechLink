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

**Next**
- [ ] Portable AppImage: built on Arch it needs glibc 2.43+. Build it on an older distribution in GitHub
      Actions (libsodium 1.0.22 from source there, as distributions ship older versions)
- [ ] Interactive GUI click-through by a human (see above)
