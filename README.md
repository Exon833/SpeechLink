# SpeechLink

End-to-end encrypted voice calls between computers, with no server in the middle and no account.
One person **hosts** a call, up to 15 others **join** it with the host's address and a shared password.

Free software under the **GNU General Public License v3 or later** (see [LICENSE](LICENSE)).

## How it protects the call

| What | How |
|---|---|
| Only people with the password can join | **CPace** password-authenticated key exchange ([draft-irtf-cfrg-cpace-21](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/)), ristretto255 + SHA-512. Recording a handshake gives an attacker nothing to guess the password against offline. |
| Password guessing at the host | Each failed join is counted the moment the host answers. An address (IPv6: a /64 network) is slowed down exponentially after 3 failures, and at most **100 failed joins per hour** are allowed in total. The host's window warns about failed attempts. |
| Floods and faked addresses | The host first sends a small **return-address cookie** (as WireGuard and DTLS do); only a sender that really receives at its address gets any expensive work done, and every reply is smaller than its request. Handshakes run on their own thread, so joins never stall the audio. |
| Future quantum computers | The session key also mixes in **X-Wing** (ML-KEM-768 + X25519). The password is stretched with **Argon2id** (256 MiB per guess) before CPace. |
| Eavesdropping and tampering | **ChaCha20-Poly1305**, 256-bit keys, a separate key per direction, replay protection. |
| Stolen key during a long call | Keys are replaced by a one-way hash of themselves every ~22 minutes and the old ones wiped (forward secrecy within the call). |
| Learning what is said from packet sizes | Opus in **hard constant bitrate**, fixed-size encrypted packets sent continuously, also during silence, mute and hang-up (RFC 6562). |
| Someone in the middle | Each participant sees a **check code** (e.g. `K7Q-M2X`); the host sees the same code next to that participant. Read it out loud. |
| Keys in memory | Locked memory that never reaches swap, wiped after use; core dumps disabled; the password box is emptied as soon as the call starts. |

In a group call the host decrypts and mixes everyone's audio, then sends each participant an
encrypted mix of everyone else. The host knows the password and is in the call, so this adds no
new trust. Participants are protected from everyone outside the call.

What the password cannot protect against, by design:
- **Anyone who knows the password is trusted.** They can join, and could even pretend to be the host
  to someone joining. Share the password only with the people in the call, and use a fresh one per call.
- **Weak passwords.** 100 guesses an hour is slow, but "password123" falls quickly. Use several random words.
- **Joining can be paused by an attacker with many addresses** who uses up the 100 failed joins per hour.
  The host's window then says so; restarting hosting (ideally with a new password) resets it.

## Download

`SpeechLink-x86_64.AppImage` on the [Releases](https://github.com/Exon833/SpeechLink/releases) page runs on
64-bit Linux with **glibc 2.35 or newer** (Ubuntu 22.04, Debian 12, Fedora 36 and later) and needs only
libX11, ALSA (`libasound`) and the PulseAudio client library (`libpulse`, also on PipeWire systems)
from the system. Check it against `SHA256SUMS`, then `chmod +x` and run it.
Releases from v1.0.1 on are built by [GitHub Actions](.github/workflows/appimage.yml) on Ubuntu 22.04;
the v1.0.0 AppImage was built on Arch Linux and needs glibc 2.43.

## Names and choosing someone's microphone

- Everyone can type a **name** (optional, up to 32 bytes). It is shown to the others in the call and travels
  only inside the encrypted channel. Names are not proof of identity: anyone with the password can pick any
  name, so the **check code** is still what proves who you are talking to.
- If someone has several microphones (for example a USB interface and a webcam), they can tick
  **"Let others choose which of my microphones they hear"**. It is **off by default**. Only then are their
  microphone names shared, and each listener gets a *Hear:* button on that person's row to switch between
  their default microphone and the others. Every listener chooses only for themselves; everyone else keeps
  hearing the default.
- The owner sees "Someone is listening to your: ..." whenever one of their other microphones is in use,
  and unticking the box stops it at once for everyone.
- Microphones are listed through PulseAudio or PipeWire. Monitor sources (recordings of what the speakers
  play) are never offered.
- An observer of the network traffic can see that an extra microphone stream is being sent (more packets
  per second), but not what is said or which microphone it is.

## Build

Needs a C++20 compiler, CMake 3.20+, and development files for libsodium (1.0.22 or newer),
Opus, PortAudio, libpulse and libX11. On Arch Linux:

```bash
sudo pacman -S --needed base-devel cmake libsodium opus portaudio libx11 libpulse
```

```bash
cmake -S . -B build
cmake --build build -j
./build/speechlink_selftest
./build/speechlink
```

Debugging stays on in every build: debug symbols, assertions, and an always-on log at
`~/.local/state/speechlink/speechlink.log` (owner-readable only; never contains keys or passwords).

Extra checks for developers:

```bash
cmake -S . -B build-asan -DSPEECHLINK_SANITIZE=ON && cmake --build build-asan && ctest --test-dir build-asan --output-on-failure
CXX=clang++ cmake -S . -B build-fuzz -DSPEECHLINK_FUZZ=ON && cmake --build build-fuzz --target speechlink_fuzz
mkdir -p build-fuzz/corpus && ./build-fuzz/speechlink_fuzz build-fuzz/corpus Tests/FuzzSeeds -max_total_time=600
```

## Use

1. **Host:** choose *Host a call*, keep or change the port (default 47800), type a password of at least
   10 characters, press *Start hosting*. Tell the others your address and the password, ideally in person.
2. **Join:** choose *Join a call*, type the host's address and port and the same password, press *Join*.
   Checking the password takes about a second on each side (that is Argon2id doing its job).
3. Compare the check code with the host by voice.

Over the internet the host must forward the UDP port on their router (or both sides use a VPN).
On a home network it works as is. If a firewall is active, allow the UDP port on the host.

## Project layout

| Folder | Contents |
|---|---|
| `Crypto/` | Password handshake (CPace + X-Wing + key schedule) and the encrypted packet channel |
| `Network/` | UDP socket, the call session (participants, joins, throttling), names and microphone choices |
| `Audio/` | Microphone/speaker (PortAudio), named microphones (PulseAudio/PipeWire) and the Opus codec |
| `UI/` | The window and widgets, drawn directly with Xlib |
| `Functions/` | Call threads and mixing, secure memory, debug log |
| `Main/` | Program entry and screen layout |
| `Tests/` | Self-test and fuzzing harness |
| `Packaging/` | Desktop entry, placeholder icon and AppImage build script |
| `.github/workflows/` | Portable AppImage build (Ubuntu 22.04 container), start-up test on several distributions |

## Known limitations

- Linux only (X11, or XWayland on Wayland desktops).
- Uses the microphone and speaker chosen in your desktop's sound settings (through PipeWire or PulseAudio when available).
- No automatic NAT traversal: that would need a third-party server that learns who calls whom.
- The ClientHello is 1282 bytes, which can be fragmented on unusual networks with an MTU below about 1310 bytes.
