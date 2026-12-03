package wire

import (
	"bufio"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
	"unicode/utf8"

	"github.com/mmdmcy/belleke/internal/identity"
	"golang.org/x/crypto/curve25519"
)

// MaxControl is the largest sealed control message we read (chat is text).
const MaxControl = 64 * 1024

// Protocol is the version of the call handshake. Version 2 is the
// post-quantum one (X25519 and ML-KEM-768 together); a device speaking
// version 1 (X25519 only) is refused, with no fallback.
const Protocol = 2

// Sizes of the handshake fields.
const (
	NonceSize = 16
	// MaxName is the longest name, in bytes, a hello carries.
	MaxName = 40
)

// OldPeerRefusal is what a device on protocol 2 answers a protocol 1 hello
// with. A protocol 1 caller shows it as "refused: ..." on its own screen.
const OldPeerRefusal = "update Belleke on this device: the device you call only accepts the post-quantum protocol 2"

// ErrOldPeer is returned by Accept when the caller speaks an older protocol.
var ErrOldPeer = errors.New("a caller on an old Belleke (protocol 1, not post-quantum) was refused: that device must update Belleke")

// Hello opens a call: the caller's name, its fresh X25519 share and ML-KEM-768
// encapsulation key for this call, a nonce, and a signature by its device key
// over all of it plus the callee's id, so the callee knows who is calling and
// that the hello was meant for it.
type Hello struct {
	Belleke   int    `json:"belleke"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Ephemeral []byte `json:"eph"`
	KEM       []byte `json:"kem,omitempty"`
	Nonce     []byte `json:"nonce"`
	Signature []byte `json:"sig"`
}

// Welcome answers a hello: the callee's fresh X25519 share and the ML-KEM-768
// ciphertext for the caller's key, signed together with everything the caller
// sent.
type Welcome struct {
	Ephemeral  []byte `json:"eph,omitempty"`
	Ciphertext []byte `json:"ct,omitempty"`
	Signature  []byte `json:"sig,omitempty"`
	Refused    string `json:"refused,omitempty"`
}

// Message is one control message inside a call.
type Message struct {
	Type string `json:"t"`
	Text string `json:"text,omitempty"`
	Port int    `json:"port,omitempty"`
}

// Message types.
const (
	MsgRing   = "ring"   // caller: I am calling you
	MsgAccept = "accept" // callee: picked up; Port is my UDP port for sound
	MsgReject = "reject" // callee: not now
	MsgHangup = "hangup"
	MsgChat   = "chat"
	MsgPing   = "ping"
	MsgAudio  = "audio" // caller: Port is my UDP port for sound
)

// Session is one established call channel over TCP.
type Session struct {
	Conn      net.Conn
	PeerID    string
	PeerName  string
	Initiator bool
	sealer    *Sealer
	reader    *bufio.Reader
}

// transcript joins a label and fields, each field with its length in front,
// so no two different handshakes give the same bytes.
func transcript(label string, fields ...[]byte) []byte {
	out := []byte(label)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// helloBytes is what the caller signs: every field of the hello but the
// signature, and the callee's id.
func helloBytes(h *Hello, calleeID string) []byte {
	return transcript("belleke hello v2\n", []byte(h.ID), []byte(calleeID), []byte(h.Name), h.Ephemeral, h.KEM, h.Nonce)
}

// welcomeBytes is what the callee signs: both ids, its own share and
// ciphertext, and the whole signed hello (with the caller's signature).
func welcomeBytes(w *Welcome, h *Hello, calleeID string) []byte {
	return transcript("belleke welcome v2\n", []byte(calleeID), []byte(h.ID), w.Ephemeral, w.Ciphertext, helloBytes(h, calleeID), h.Signature)
}

// handshakeTranscript is what the call key is bound to: both hellos.
func handshakeTranscript(w *Welcome, h *Hello, calleeID string) []byte {
	return transcript("belleke handshake v2\n", helloBytes(h, calleeID), welcomeBytes(w, h, calleeID))
}

// validHello checks the version and every length of a hello.
func validHello(h *Hello) error {
	if h.Belleke < 1 {
		return errors.New("not a belleke hello")
	}
	if h.Belleke < Protocol {
		return ErrOldPeer
	}
	if h.Belleke != Protocol {
		return fmt.Errorf("unknown Belleke protocol %d", h.Belleke)
	}
	if len(h.Ephemeral) != curve25519.PointSize || len(h.KEM) != mlkem.EncapsulationKeySize768 ||
		len(h.Nonce) != NonceSize || len(h.Name) > MaxName || len(h.Signature) != ed25519.SignatureSize {
		return errors.New("not a belleke hello: wrong field length")
	}
	return nil
}

// validWelcome checks every length of a welcome.
func validWelcome(w *Welcome) error {
	if len(w.Ephemeral) != curve25519.PointSize || len(w.Ciphertext) != mlkem.CiphertextSize768 ||
		len(w.Signature) != ed25519.SignatureSize {
		return errors.New("not a belleke welcome: wrong field length")
	}
	return nil
}

// shortName cuts a name to MaxName bytes on a character boundary.
func shortName(name string) string {
	if len(name) <= MaxName {
		return name
	}
	cut := MaxName
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut]
}

func writeJSON(conn net.Conn, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(conn, raw)
}

func writeFrame(w io.Writer, raw []byte) error {
	if len(raw) > MaxControl {
		return errors.New("message too large")
	}
	buf := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(buf, uint32(len(raw)))
	copy(buf[4:], raw)
	_, err := w.Write(buf)
	return err
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > MaxControl {
		return nil, errors.New("bad frame size")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Dial opens a call channel to a device at addr whose id we trust.
func Dial(addr string, me *identity.Identity, myName string, peerID string, timeout time.Duration) (*Session, error) {
	peerPub, err := identity.Decode(peerID)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	s, err := dial(conn, me, myName, peerID, peerPub, timeout)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

func dial(conn net.Conn, me *identity.Identity, myName, peerID string, peerPub ed25519.PublicKey, timeout time.Duration) (*Session, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	eph, err := NewEphemeral()
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	hello := &Hello{Belleke: Protocol, ID: me.ID(), Name: shortName(myName), Ephemeral: eph.Public[:], KEM: dk.EncapsulationKey().Bytes(), Nonce: nonce}
	hello.Signature = me.Sign(helloBytes(hello, peerID))
	if err := writeJSON(conn, hello); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	raw, err := readFrame(reader)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, err
		}
		// A protocol 1 device closes the connection on a protocol 2 hello
		// without a word.
		return nil, fmt.Errorf("the other device hung up during call setup (%v): it may run an old Belleke (protocol 1, not post-quantum) and must update Belleke", err)
	}
	var welcome Welcome
	if err := json.Unmarshal(raw, &welcome); err != nil {
		return nil, err
	}
	if welcome.Refused != "" {
		return nil, fmt.Errorf("refused: %s", welcome.Refused)
	}
	if err := validWelcome(&welcome); err != nil {
		return nil, err
	}
	if !identity.Verify(peerPub, welcomeBytes(&welcome, hello, peerID), welcome.Signature) {
		return nil, errors.New("the other side did not prove who it is")
	}
	var theirs [32]byte
	copy(theirs[:], welcome.Ephemeral)
	xShared, err := eph.Shared(theirs)
	if err != nil {
		return nil, err
	}
	kemShared, err := dk.Decapsulate(welcome.Ciphertext)
	if err != nil {
		return nil, err
	}
	key, err := CallKey(kemShared, xShared, nonce, handshakeTranscript(&welcome, hello, peerID))
	if err != nil {
		return nil, err
	}
	sealer, err := NewSealer(key, true)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &Session{Conn: conn, PeerID: peerID, Initiator: true, sealer: sealer, reader: reader}, nil
}

// Trusted answers whether a device id is one we talk to; the caller's name is
// given so the UI can show who is knocking.
type Trusted func(id string, name string) bool

// Accept answers a hello on an incoming connection. Untrusted callers get a
// refusal and nothing else: no key, no name. A caller on an older protocol is
// told to update Belleke.
func Accept(conn net.Conn, me *identity.Identity, trusted Trusted, timeout time.Duration) (*Session, error) {
	s, err := accept(conn, me, trusted, timeout)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

func accept(conn net.Conn, me *identity.Identity, trusted Trusted, timeout time.Duration) (*Session, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reader := bufio.NewReader(conn)
	raw, err := readFrame(reader)
	if err != nil {
		return nil, err
	}
	var hello Hello
	if err := json.Unmarshal(raw, &hello); err != nil {
		return nil, errors.New("not a belleke hello")
	}
	// Every refusal from here on says why, so a caller on protocol 2 can
	// tell it from the silence of a device on protocol 1. A refusal carries
	// no key and no name.
	if err := validHello(&hello); err != nil {
		if errors.Is(err, ErrOldPeer) {
			_ = writeJSON(conn, &Welcome{Refused: OldPeerRefusal})
		} else if hello.Belleke >= Protocol {
			_ = writeJSON(conn, &Welcome{Refused: err.Error()})
		}
		return nil, err
	}
	peerPub, err := identity.Decode(hello.ID)
	if err != nil || !identity.Verify(peerPub, helloBytes(&hello, me.ID()), hello.Signature) {
		_ = writeJSON(conn, &Welcome{Refused: "the hello did not prove who sent it"})
		return nil, errors.New("the caller did not prove who it is")
	}
	if !trusted(hello.ID, hello.Name) {
		_ = writeJSON(conn, &Welcome{Refused: "pair first"})
		return nil, fmt.Errorf("untrusted caller %s", hello.Name)
	}
	ek, err := mlkem.NewEncapsulationKey768(hello.KEM)
	if err != nil {
		_ = writeJSON(conn, &Welcome{Refused: "bad ML-KEM key"})
		return nil, errors.New("not a belleke hello: bad ML-KEM key")
	}
	eph, err := NewEphemeral()
	if err != nil {
		return nil, err
	}
	var theirs [32]byte
	copy(theirs[:], hello.Ephemeral)
	xShared, err := eph.Shared(theirs)
	if err != nil {
		return nil, err
	}
	kemShared, ciphertext := ek.Encapsulate()
	welcome := &Welcome{Ephemeral: eph.Public[:], Ciphertext: ciphertext}
	welcome.Signature = me.Sign(welcomeBytes(welcome, &hello, me.ID()))
	key, err := CallKey(kemShared, xShared, hello.Nonce, handshakeTranscript(welcome, &hello, me.ID()))
	if err != nil {
		return nil, err
	}
	sealer, err := NewSealer(key, false)
	if err != nil {
		return nil, err
	}
	if err := writeJSON(conn, welcome); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &Session{Conn: conn, PeerID: hello.ID, PeerName: hello.Name, Initiator: false, sealer: sealer, reader: reader}, nil
}

// Send seals and writes one control message.
func (s *Session) Send(m Message) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFrame(s.Conn, s.sealer.SealControl(raw))
}

// Receive reads and opens the next control message.
func (s *Session) Receive() (Message, error) {
	raw, err := readFrame(s.reader)
	if err != nil {
		return Message{}, err
	}
	plain, err := s.sealer.OpenControl(raw)
	if err != nil {
		return Message{}, err
	}
	var m Message
	if err := json.Unmarshal(plain, &m); err != nil {
		return Message{}, err
	}
	if len(m.Text) > 4000 {
		m.Text = m.Text[:4000]
	}
	return m, nil
}

// SealAudio and OpenAudio seal sound for the UDP side of this call.
func (s *Session) SealAudio(frame []byte) []byte { return s.sealer.SealAudio(frame) }

// OpenAudio opens a sound packet of this call.
func (s *Session) OpenAudio(packet []byte) (uint64, []byte, error) { return s.sealer.OpenAudio(packet) }

// Close ends the channel.
func (s *Session) Close() error { return s.Conn.Close() }

// PeerPublic is the peer's device key.
func (s *Session) PeerPublic() ed25519.PublicKey {
	pub, _ := identity.Decode(s.PeerID)
	return pub
}
