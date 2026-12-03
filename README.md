# Belleke

A private voice call between two people on the same network, in one small
window. For the two of you who sit in the same house with headsets on and
still open Discord to hear each other over the game.

No account. No server. Nothing leaves your home network. Written in Go, one
executable for Linux, macOS and Windows.

"Belleke" is Flemish for "little bell": you ring someone.

## What it does

- Finds the other Belleke on your Wi-Fi or cable by itself (a two-second
  beacon on UDP port 47547). No addresses to type.
- Trust a device once: both screens show the same six digits; if they match,
  press Trust on both sides. After that, one button calls.
- Voice both ways, 20 ms frames, about 60 ms of buffer. Mute button. A small
  meter for your microphone and their sound.
- Chat during a call, kept per device. A call log (who, when, how long,
  answered or missed).
- Your name is whatever you type at the top; the other side sees it.

## What it does not do

Groups, video, calls over the internet (it is for one network; a device on
the same VPN or Tailscale network can be called by address from the command
line later), noise suppression, screen sharing. Discord does those. Belleke
does one thing.

## Security, in plain words

- Each device makes an Ed25519 key on first start and keeps it in its config
  folder (`identity.json`, readable by you only). The public key is the
  device's name on the network.
- A device only accepts calls from devices it trusts. Trusting means you
  compared the six-digit fingerprint of the two keys on both screens. An
  unknown caller is refused before anything else is exchanged; you may trust
  it from the pop-up if the digits match.
- Every call agrees a fresh key with a post-quantum hybrid: X25519 and
  ML-KEM-768 (Go's `crypto/mlkem`) together. The caller sends a fresh X25519
  share (32 bytes) and a fresh ML-KEM-768 encapsulation key (1184 bytes); the
  callee answers with its own X25519 share and the ML-KEM ciphertext (1088
  bytes). Each side signs what it sends with its device key, together with
  the other side's id, a 16-byte nonce and, for the callee, the caller's whole
  signed hello.
- The call key is HKDF-SHA256 over the ML-KEM-768 shared secret followed by
  the X25519 shared secret (the concatenation combiner of TLS 1.3's
  X25519MLKEM768), with the nonce as salt and a SHA-256 hash of the whole
  handshake (both hellos: both ids, the name, both shares, the encapsulation
  key, the ciphertext) in its info. Breaking X25519 alone or ML-KEM alone does
  not give the key, so a recording of a call made today cannot be opened by a
  quantum computer later.
- Control messages (TCP) and sound (UDP) are sealed with ChaCha20-Poly1305,
  each direction with its own nonce space and a replay window. A 256-bit key
  and ChaCha20-Poly1305 are not weakened in a way that matters by a quantum
  computer. Only the Go standard library and `golang.org/x/crypto`.
- Not post-quantum: the Ed25519 device keys and their signatures (trust, the
  six digits, who is calling). They protect against someone pretending to be
  a device during a call setup, which needs a quantum computer at that
  moment, not later; what is said in a call stays secret either way.
- The call protocol is version 2. A device on version 1 (X25519 only, every
  earlier Belleke) is refused, with no classical fallback: its caller sees "update
  Belleke on this device", and a call to it says to update Belleke there.
  Both devices need the new Belleke to call each other.
- Sound is plain PCM inside the sealed packets (48 kHz, mono, 16-bit): about
  0.8 Mbit/s each way, nothing a home network notices, and no codec library to
  trust or build on three platforms.
- The beacon says your name, your public key and two port numbers. Nothing
  else is ever broadcast.

## Run

Download the build for your system (or build it, below), start it on both
devices, type your names, press Trust on both when the digits match, press
Call.

Sound comes from the default microphone and goes to the default speaker or
headset of the system. Pick the headset in your system's sound settings.

Config folder: `~/.config/belleke` on Linux, `~/Library/Application
Support/belleke` on macOS, `%AppData%\belleke` on Windows. Delete it to start
over.

`belleke -selftest` runs two devices inside one process, sets up a call, sends
sound both ways, chats, hangs up and checks the log: the whole path except the
microphone and speaker.

## Build

Go 1.24 or newer and a C compiler (Fyne draws through OpenGL; miniaudio talks
to the sound system).

```sh
go build ./cmd/belleke                                   # this machine
CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc GOOS=windows GOARCH=amd64 \
  go build -ldflags "-H windowsgui -s -w" ./cmd/belleke  # Windows, from Linux
```

macOS builds on a Mac (`go build`); Xcode's command line tools are enough.

Linux needs the usual OpenGL and X11 headers (`libgl1-mesa-dev xorg-dev` on
Debian/Ubuntu). Windows and macOS need nothing besides the compiler.

## Icon

A bell with a face and a gamer headset, drawn as pixel art: by hand at 32 px
(`cmd/belleke/belleke-32.png`, the same grid as `internal/ui/belleke.svg`)
and at 16 px (`cmd/belleke/belleke-16.png`). The window takes
`internal/ui/belleke.png`, the 32 px grid at 256 px (embedded); `belleke.exe`
takes `cmd/belleke/belleke.ico` through `cmd/belleke/rsrc_windows_amd64.syso`,
which Go links into every Windows amd64 build. After a change to the grids
(ImageMagick and MinGW's windres; larger sizes are the 32 px grid scaled with
nearest-neighbour, so the pixels stay sharp):

```sh
cd cmd/belleke
convert belleke-32.png -filter point -resize 256x256 PNG32:../../internal/ui/belleke.png
for s in 24 48 64; do convert belleke-32.png -filter point -resize ${s}x$s PNG32:/tmp/belleke-$s.png; done
convert belleke-16.png /tmp/belleke-24.png belleke-32.png /tmp/belleke-48.png \
  /tmp/belleke-64.png ../../internal/ui/belleke.png belleke.ico
go generate .
```

## How it is built

```
cmd/belleke          the program and the self-test
internal/identity    the device key and the six-digit fingerprint
internal/wire        beacons (discovery), the signed hybrid handshake, sealing
internal/audio       20 ms PCM frames, jitter buffer, miniaudio devices
internal/call        the call: ring, answer, sound both ways, chat, log
internal/store       settings, trusted devices, call log, chats (JSON)
internal/ui          the window (Fyne)
```

`go test ./...` covers the key agreement, sealing and replay windows, the
handshake (including a wrong callee, an untrusted caller, a version 1 device
on either side, wrong field lengths, and a changed or swapped field anywhere
in the handshake, ML-KEM key and ciphertext included), the jitter
buffer, the store, and a full call between two engines in one process.

MIT. Not affiliated with Discord.
