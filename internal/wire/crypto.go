// Package wire is how two Belleke devices talk: finding each other on the
// network, agreeing a key for one call, and sealing every message and every
// 20 ms of sound with it.
//
// Trust: a device is known by its Ed25519 key (package identity). A call is
// only set up between two devices that have trusted each other once (they
// compared the six-digit fingerprint). For each call the caller makes a fresh
// X25519 key pair and a fresh ML-KEM-768 key pair and sends both public
// halves; the callee answers with its own fresh X25519 key and an ML-KEM
// ciphertext for the caller's key. Each side signs what it sends with its
// device key, together with the other side's id, a nonce and (the callee)
// everything the caller sent. The call key comes from HKDF-SHA256 over both
// shared secrets and a hash of the whole handshake (see CallKey): breaking
// X25519 alone or ML-KEM-768 alone does not give the key. Everything after
// that is ChaCha20-Poly1305: control messages over TCP, sound over UDP, each
// direction with its own nonce space, so nothing can be replayed or
// reflected. Only the Go standard library and golang.org/x/crypto are used.
package wire

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// Direction bytes: the first byte of every nonce says who sent it and over
// which channel, so the two sides never produce the same nonce.
const (
	dirControlAB byte = 0
	dirControlBA byte = 1
	dirAudioAB   byte = 2
	dirAudioBA   byte = 3
)

// Ephemeral is one call's X25519 key pair.
type Ephemeral struct {
	Public  [32]byte
	private [32]byte
}

// NewEphemeral makes a fresh X25519 key pair.
func NewEphemeral() (*Ephemeral, error) {
	var e Ephemeral
	if _, err := io.ReadFull(rand.Reader, e.private[:]); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(e.private[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(e.Public[:], pub)
	return &e, nil
}

// Shared is the X25519 agreement of our ephemeral private key with their
// ephemeral public key. An all-zero result (a low-order peer key) is refused.
func (e *Ephemeral) Shared(theirs [32]byte) ([]byte, error) {
	shared, err := curve25519.X25519(e.private[:], theirs[:])
	if err != nil {
		return nil, err
	}
	var acc byte
	for _, b := range shared {
		acc |= b
	}
	if acc == 0 {
		return nil, errors.New("weak peer key")
	}
	return shared, nil
}

// CallKey derives the 32-byte call key from the two shared secrets of one
// call, the call nonce and the transcript of the handshake.
//
// The combiner is the one of TLS 1.3's X25519MLKEM768 hybrid
// (draft-ietf-tls-ecdhe-mlkem): the input keying material is the ML-KEM-768
// shared secret followed by the X25519 shared secret, a plain concatenation of
// two fixed-length secrets, so the key stays secret while either one does.
// As TLS binds its key schedule to the transcript hash, the HKDF info here
// carries SHA-256 of the transcript: both signed hellos, which hold both
// device ids, the caller's name, both X25519 shares, the ML-KEM encapsulation
// key, the ML-KEM ciphertext and the nonce. The nonce is HKDF's salt.
func CallKey(mlkemShared, x25519Shared, nonce, transcript []byte) ([]byte, error) {
	if len(mlkemShared) != mlkem.SharedKeySize || len(x25519Shared) != curve25519.PointSize {
		return nil, errors.New("bad shared secret length")
	}
	ikm := make([]byte, 0, len(mlkemShared)+len(x25519Shared))
	ikm = append(ikm, mlkemShared...)
	ikm = append(ikm, x25519Shared...)
	th := sha256.Sum256(transcript)
	info := append([]byte("belleke call v2 mlkem768x25519\n"), th[:]...)
	reader := hkdf.New(sha256.New, ikm, nonce, info)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Sealer seals and opens for one call. `initiator` decides which nonce bytes
// are ours.
type Sealer struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	initiator   bool
	controlOut  atomic.Uint64
	audioOut    atomic.Uint64
	controlIn   uint64
	audioWindow replayWindow
}

// NewSealer wraps a call key.
func NewSealer(key []byte, initiator bool) (*Sealer, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, initiator: initiator}, nil
}

func (s *Sealer) nonce(dir byte, counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	n[0] = dir
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

func (s *Sealer) dirs() (controlOut, controlIn, audioOut, audioIn byte) {
	if s.initiator {
		return dirControlAB, dirControlBA, dirAudioAB, dirAudioBA
	}
	return dirControlBA, dirControlAB, dirAudioBA, dirAudioAB
}

// SealControl seals one control message; the counter travels in front so the
// reader uses the same nonce.
func (s *Sealer) SealControl(plain []byte) []byte {
	out, _, _, _ := s.dirs()
	counter := s.controlOut.Add(1)
	nonce := s.nonce(out, counter)
	buf := make([]byte, 8, 8+len(plain)+chacha20poly1305.Overhead)
	binary.BigEndian.PutUint64(buf, counter)
	return s.aead.Seal(buf, nonce, plain, nil)
}

// OpenControl opens a control message; counters must strictly increase.
func (s *Sealer) OpenControl(sealed []byte) ([]byte, error) {
	if len(sealed) < 8+chacha20poly1305.Overhead {
		return nil, errors.New("short control message")
	}
	_, in, _, _ := s.dirs()
	counter := binary.BigEndian.Uint64(sealed[:8])
	if counter <= s.controlIn {
		return nil, errors.New("replayed control message")
	}
	plain, err := s.aead.Open(nil, s.nonce(in, counter), sealed[8:], nil)
	if err != nil {
		return nil, err
	}
	s.controlIn = counter
	return plain, nil
}

// SealAudio seals one frame of sound; its sequence number is the counter.
func (s *Sealer) SealAudio(frame []byte) []byte {
	_, _, out, _ := s.dirs()
	counter := s.audioOut.Add(1)
	buf := make([]byte, 8, 8+len(frame)+chacha20poly1305.Overhead)
	binary.BigEndian.PutUint64(buf, counter)
	return s.aead.Seal(buf, s.nonce(out, counter), frame, nil)
}

// OpenAudio opens one frame and gives its sequence number. Sound may arrive
// out of order, so a 64-frame window decides what is a replay.
func (s *Sealer) OpenAudio(sealed []byte) (uint64, []byte, error) {
	if len(sealed) < 8+chacha20poly1305.Overhead {
		return 0, nil, errors.New("short audio packet")
	}
	_, _, _, in := s.dirs()
	counter := binary.BigEndian.Uint64(sealed[:8])
	if !s.audioWindow.fresh(counter) {
		return 0, nil, errors.New("replayed audio packet")
	}
	plain, err := s.aead.Open(nil, s.nonce(in, counter), sealed[8:], nil)
	if err != nil {
		return 0, nil, err
	}
	s.audioWindow.mark(counter)
	return counter, plain, nil
}

// replayWindow is the usual sliding bitmap (as in IPsec and WireGuard).
type replayWindow struct {
	highest uint64
	bits    uint64
}

func (w *replayWindow) fresh(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > w.highest {
		return true
	}
	if w.highest-seq >= 64 {
		return false
	}
	return w.bits&(1<<(w.highest-seq)) == 0
}

func (w *replayWindow) mark(seq uint64) {
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= 64 {
			w.bits = 0
		} else {
			w.bits <<= shift
		}
		w.highest = seq
		w.bits |= 1
		return
	}
	w.bits |= 1 << (w.highest - seq)
}
