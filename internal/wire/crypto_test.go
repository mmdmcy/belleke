package wire

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

// hybrid runs both halves of one key agreement the way Dial and Accept do and
// gives each side's key; tamper may change the ciphertext on the way.
func hybrid(t *testing.T, nonce, transcript []byte, tamper func(ct []byte)) (caller, callee []byte) {
	t.Helper()
	a, _ := NewEphemeral()
	b, _ := NewEphemeral()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(dk.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	kemB, ct := ek.Encapsulate()
	xB, _ := b.Shared(a.Public)
	callee, err = CallKey(kemB, xB, nonce, transcript)
	if err != nil {
		t.Fatal(err)
	}
	if tamper != nil {
		tamper(ct)
	}
	kemA, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	xA, _ := a.Shared(b.Public)
	caller, err = CallKey(kemA, xA, nonce, transcript)
	if err != nil {
		t.Fatal(err)
	}
	return caller, callee
}

func pair(t *testing.T) (*Sealer, *Sealer) {
	ka, kb := hybrid(t, []byte("0123456789abcdef"), []byte("transcript"), nil)
	if !bytes.Equal(ka, kb) {
		t.Fatal("the two sides derived different keys")
	}
	sa, _ := NewSealer(ka, true)
	sb, _ := NewSealer(kb, false)
	return sa, sb
}

func TestControlMessagesRoundTripAndRefuseReplay(t *testing.T) {
	a, b := pair(t)
	sealed := a.SealControl([]byte(`{"t":"ring"}`))
	plain, err := b.OpenControl(sealed)
	if err != nil || string(plain) != `{"t":"ring"}` {
		t.Fatal("round trip failed", err)
	}
	if _, err := b.OpenControl(sealed); err == nil {
		t.Fatal("replay accepted")
	}
	// A message sealed by A cannot be fed back to A (reflection).
	if _, err := a.OpenControl(a.SealControl([]byte("x"))); err == nil {
		t.Fatal("reflection accepted")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.OpenControl(sealed); err == nil {
		t.Fatal("tampering accepted")
	}
}

func TestAudioToleratesReorderButNotReplay(t *testing.T) {
	a, b := pair(t)
	p1 := a.SealAudio([]byte("one"))
	p2 := a.SealAudio([]byte("two"))
	p3 := a.SealAudio([]byte("three"))
	if seq, plain, err := b.OpenAudio(p3); err != nil || seq != 3 || string(plain) != "three" {
		t.Fatal("first packet", err)
	}
	if _, _, err := b.OpenAudio(p1); err != nil {
		t.Fatal("late packet refused", err)
	}
	if _, _, err := b.OpenAudio(p2); err != nil {
		t.Fatal("late packet refused", err)
	}
	if _, _, err := b.OpenAudio(p2); err == nil {
		t.Fatal("replay accepted")
	}
}

func TestCallKeyIsBoundToBothSecretsNonceAndTranscript(t *testing.T) {
	m := bytes.Repeat([]byte{1}, 32)
	x := bytes.Repeat([]byte{2}, 32)
	base, err := CallKey(m, x, []byte("n1"), []byte("t1"))
	if err != nil {
		t.Fatal(err)
	}
	m2 := bytes.Clone(m)
	m2[0] ^= 1
	x2 := bytes.Clone(x)
	x2[31] ^= 1
	for name, k := range map[string][]byte{
		"ML-KEM secret": must(CallKey(m2, x, []byte("n1"), []byte("t1"))),
		"X25519 secret": must(CallKey(m, x2, []byte("n1"), []byte("t1"))),
		"nonce":         must(CallKey(m, x, []byte("n2"), []byte("t1"))),
		"transcript":    must(CallKey(m, x, []byte("n1"), []byte("t2"))),
		"secret order":  must(CallKey(x, m, []byte("n1"), []byte("t1"))),
	} {
		if bytes.Equal(base, k) {
			t.Errorf("a different %s gave the same key", name)
		}
	}
	if _, err := CallKey(m[:31], x, nil, nil); err == nil {
		t.Error("a short ML-KEM secret was accepted")
	}
	if _, err := CallKey(m, append(x, 0), nil, nil); err == nil {
		t.Error("a long X25519 secret was accepted")
	}
	a, _ := NewEphemeral()
	var zero [32]byte
	if _, err := a.Shared(zero); err == nil {
		t.Fatal("all-zero peer key accepted")
	}
}

func TestTamperedCiphertextAgreesNoKey(t *testing.T) {
	caller, callee := hybrid(t, []byte("0123456789abcdef"), []byte("t"), func(ct []byte) { ct[100] ^= 0x40 })
	if bytes.Equal(caller, callee) {
		t.Fatal("a tampered ML-KEM ciphertext still gave both sides the same key")
	}
}

func must(k []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return k
}
