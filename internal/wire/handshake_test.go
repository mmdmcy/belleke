package wire

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mmdmcy/belleke/internal/identity"
)

type result struct {
	s   *Session
	err error
}

// callee listens as b, trusting everyone, and gives the outcome of one Accept.
func callee(t *testing.T, b *identity.Identity) (string, <-chan result) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			out <- result{err: err}
			return
		}
		s, err := Accept(conn, b, func(string, string) bool { return true }, 5*time.Second)
		out <- result{s, err}
	}()
	return ln.Addr().String(), out
}

// relay sits between a caller and the callee at target, lets the two
// functions change the hello and the welcome on their way, and then passes
// everything else through.
func relay(t *testing.T, target string, onHello func(*Hello), onWelcome func(*Welcome)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		defer in.Close()
		out, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer out.Close()
		inR, outR := bufio.NewReader(in), bufio.NewReader(out)
		var h Hello
		if raw, err := readFrame(inR); err != nil || json.Unmarshal(raw, &h) != nil {
			return
		}
		if onHello != nil {
			onHello(&h)
		}
		if writeJSON(out, &h) != nil {
			return
		}
		var w Welcome
		if raw, err := readFrame(outR); err != nil || json.Unmarshal(raw, &w) != nil {
			return
		}
		if onWelcome != nil {
			onWelcome(&w)
		}
		if writeJSON(in, &w) != nil {
			return
		}
		go io.Copy(out, inR)
		io.Copy(in, outR)
	}()
	return ln.Addr().String()
}

func ids(t *testing.T) (*identity.Identity, *identity.Identity) {
	a, err := identity.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := identity.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestHelloSizesAndRelayPassThrough(t *testing.T) {
	a, b := ids(t)
	addr, done := callee(t, b)
	var hello Hello
	var welcome Welcome
	via := relay(t, addr, func(h *Hello) { hello = *h }, func(w *Welcome) { welcome = *w })
	caller, err := Dial(via, a, "Ann", b.ID(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if hello.Belleke != 2 || len(hello.Ephemeral) != 32 || len(hello.KEM) != 1184 || len(hello.Nonce) != 16 || len(hello.Signature) != 64 {
		t.Fatalf("hello fields: v%d eph %d kem %d nonce %d sig %d", hello.Belleke, len(hello.Ephemeral), len(hello.KEM), len(hello.Nonce), len(hello.Signature))
	}
	if len(welcome.Ephemeral) != 32 || len(welcome.Ciphertext) != 1088 || len(welcome.Signature) != 64 {
		t.Fatalf("welcome fields: eph %d ct %d sig %d", len(welcome.Ephemeral), len(welcome.Ciphertext), len(welcome.Signature))
	}
	if err := caller.Send(Message{Type: MsgChat, Text: "hoi"}); err != nil {
		t.Fatal(err)
	}
	if m, err := r.s.Receive(); err != nil || m.Text != "hoi" {
		t.Fatal("no shared key through an honest relay", err)
	}
}

func TestOldProtocolCallerIsToldToUpdate(t *testing.T) {
	a, b := ids(t)
	addr, done := callee(t, b)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// What protocol 1 sends: an X25519 share and a nonce, no ML-KEM key.
	old := &Hello{Belleke: 1, ID: a.ID(), Name: "Ann", Ephemeral: make([]byte, 32), Nonce: make([]byte, 16)}
	old.Signature = a.Sign([]byte("protocol 1 signs other bytes"))
	if err := writeJSON(conn, old); err != nil {
		t.Fatal(err)
	}
	raw, err := readFrame(bufio.NewReader(conn))
	if err != nil {
		t.Fatal("no answer for the old caller", err)
	}
	var w Welcome
	if err := json.Unmarshal(raw, &w); err != nil || w.Refused != OldPeerRefusal || w.Ephemeral != nil || w.Ciphertext != nil {
		t.Fatalf("old caller got %s", raw)
	}
	if r := <-done; !errors.Is(r.err, ErrOldPeer) || r.s != nil {
		t.Fatalf("callee: %v", r.err)
	}
}

func TestOldProtocolCalleeGivesAnUpdateMessage(t *testing.T) {
	a, b := ids(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		// What protocol 1 does with a hello it does not know: close.
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = readFrame(bufio.NewReader(conn))
		conn.Close()
	}()
	_, err := Dial(ln.Addr().String(), a, "Ann", b.ID(), 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "must update Belleke") {
		t.Fatalf("error: %v", err)
	}
}

// A changed field anywhere in the handshake ends it: no session on the
// caller's side, so no key is agreed.
func TestTamperingWithTheHandshakeFailsTheCall(t *testing.T) {
	a, b := ids(t)
	// A hello and a welcome from another call between the same two devices,
	// for swapping fields in.
	var other Hello
	var otherW Welcome
	{
		addr, done := callee(t, b)
		via := relay(t, addr, func(h *Hello) { other = *h }, func(w *Welcome) { otherW = *w })
		if _, err := Dial(via, a, "Ann", b.ID(), 5*time.Second); err != nil {
			t.Fatal(err)
		}
		<-done
	}
	flip := func(p []byte) { p[len(p)/2] ^= 1 }
	cases := map[string]struct {
		hello   func(*Hello)
		welcome func(*Welcome)
	}{
		"ML-KEM encapsulation key":      {hello: func(h *Hello) { flip(h.KEM) }},
		"ML-KEM ciphertext":             {welcome: func(w *Welcome) { flip(w.Ciphertext) }},
		"caller X25519 share":           {hello: func(h *Hello) { flip(h.Ephemeral) }},
		"callee X25519 share":           {welcome: func(w *Welcome) { flip(w.Ephemeral) }},
		"name":                          {hello: func(h *Hello) { h.Name = "Mallory" }},
		"nonce":                         {hello: func(h *Hello) { flip(h.Nonce) }},
		"encapsulation key of another":  {hello: func(h *Hello) { h.KEM = other.KEM }},
		"X25519 share of another call":  {hello: func(h *Hello) { h.Ephemeral = other.Ephemeral }},
		"ciphertext of another call":    {welcome: func(w *Welcome) { w.Ciphertext = otherW.Ciphertext }},
		"welcome of another call":       {welcome: func(w *Welcome) { *w = otherW }},
		"caller signature":              {hello: func(h *Hello) { flip(h.Signature) }},
		"callee signature":              {welcome: func(w *Welcome) { flip(w.Signature) }},
		"hello replayed from last call": {hello: func(h *Hello) { *h = other }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			addr, done := callee(t, b)
			via := relay(t, addr, c.hello, c.welcome)
			s, err := Dial(via, a, "Ann", b.ID(), 5*time.Second)
			if err == nil {
				s.Close()
				t.Fatal("the call went through")
			}
			r := <-done
			t.Logf("caller: %v; callee: %v", err, r.err)
			if r.s != nil {
				// The callee answered before the change; it holds a key
				// nobody else has, and nothing it sends is read.
				r.s.Close()
			}
		})
	}
}

func TestWrongLengthsAreRefused(t *testing.T) {
	a, b := ids(t)
	good := func() *Hello {
		return &Hello{Belleke: 2, ID: a.ID(), Name: "Ann", Ephemeral: make([]byte, 32), KEM: make([]byte, 1184), Nonce: make([]byte, 16), Signature: make([]byte, ed25519.SignatureSize)}
	}
	if err := validHello(good()); err != nil {
		t.Fatal("a well-formed hello refused:", err)
	}
	for name, change := range map[string]func(*Hello){
		"short ML-KEM key": func(h *Hello) { h.KEM = h.KEM[:1183] },
		"long ML-KEM key":  func(h *Hello) { h.KEM = append(h.KEM, 0) },
		"no ML-KEM key":    func(h *Hello) { h.KEM = nil },
		"short X25519":     func(h *Hello) { h.Ephemeral = h.Ephemeral[:31] },
		"short nonce":      func(h *Hello) { h.Nonce = h.Nonce[:8] },
		"long name":        func(h *Hello) { h.Name = strings.Repeat("x", 41) },
		"short signature":  func(h *Hello) { h.Signature = h.Signature[:63] },
	} {
		h := good()
		change(h)
		if err := validHello(h); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	gw := func() *Welcome {
		return &Welcome{Ephemeral: make([]byte, 32), Ciphertext: make([]byte, 1088), Signature: make([]byte, 64)}
	}
	if err := validWelcome(gw()); err != nil {
		t.Fatal("a well-formed welcome refused:", err)
	}
	for name, change := range map[string]func(*Welcome){
		"short ciphertext": func(w *Welcome) { w.Ciphertext = w.Ciphertext[:1087] },
		"long ciphertext":  func(w *Welcome) { w.Ciphertext = append(w.Ciphertext, 0) },
		"long X25519":      func(w *Welcome) { w.Ephemeral = append(w.Ephemeral, 0) },
	} {
		w := gw()
		change(w)
		if err := validWelcome(w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Over the wire too, on both sides.
	addr, done := callee(t, b)
	if _, err := Dial(relay(t, addr, func(h *Hello) { h.KEM = h.KEM[:1183] }, nil), a, "Ann", b.ID(), 5*time.Second); err == nil {
		t.Fatal("a short ML-KEM key went through")
	}
	if r := <-done; r.err == nil || !strings.Contains(r.err.Error(), "wrong field length") {
		t.Fatalf("callee: %v", r.err)
	}
	addr, done = callee(t, b)
	_, err := Dial(relay(t, addr, nil, func(w *Welcome) { w.Ciphertext = w.Ciphertext[:1087] }), a, "Ann", b.ID(), 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "wrong field length") {
		t.Fatalf("caller: %v", err)
	}
	<-done
}

func TestLongNamesAreCutOnACharacterBoundary(t *testing.T) {
	name := strings.Repeat("ë", 30) // 60 bytes
	if got := shortName(name); len(got) != 40 || got != strings.Repeat("ë", 20) {
		t.Fatalf("%q", got)
	}
	if got := shortName("a" + name); len(got) != 39 {
		t.Fatalf("%q (%d bytes)", got, len(got))
	}
}
