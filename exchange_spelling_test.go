package keri

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// The tests in this file hold q, a, e and dt to one spelling. Each message is
// built by hand with its size and identifier computed for exactly what it says
// and signed by its sender, so the one fault in it is the one the case names.
//
// Where a case says keripy refuses it, keripy 1.3.6's Exchanger, fed the same
// signed message, refuses it too. Where a case says keripy takes it, keripy is
// laxer, but it is not the form BuildExchange makes: it is a second spelling of
// a message, which would carry a second identifier, and keri-go refuses it.

const spellingRecipient = "EBHuxd-8Q6mUp5q7sGdnKq3m-hz5G0rkPEUZ6Ihm-JvB"
const spellingDT = "2026-11-14T12:00:00.000000+00:00"

type exnParts struct{ rp, p, dt, q, a, e string }

// handMadeExchange writes a message from its parts with its own size and
// identifier, and signs it with the sender's key.
func handMadeExchange(t *testing.T, m exnParts) []byte {
	t.Helper()
	key := exchangeKey("a")
	sender, _ := MatterQB64(CodeEd25519N, key.Public().(ed25519.PublicKey))
	if m.dt == "" {
		m.dt = spellingDT
	}
	raw := []byte(`{"v":"KERI10JSON000000_","t":"exn","d":"` + saidDummy() + `","i":"` + sender +
		`","rp":"` + m.rp + `","p":"` + m.p + `","dt":"` + m.dt + `","r":"/test/route","q":` + m.q +
		`,"a":` + m.a + `,"e":` + m.e + `}`)
	vs, err := VersionString(ProtocolKERI, V1, len(raw))
	if err != nil {
		t.Fatal(err)
	}
	copy(raw[versionFieldOffset:versionFieldOffset+versionStringLen(V1)], vs)
	said, err := saidOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(saidDummy()), []byte(said), 1)
	cigar, _ := MatterQB64(CodeEd25519Sig, ed25519.Sign(key, raw))
	att, err := AttachReceiptCouples([]ReceiptCouple{{Witness: sender, CigarQB64: cigar}})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, att...)
}

// The hand-made form is read when nothing is wrong with it, so a refusal below
// is the case's own fault and not the harness's.
func TestAHandMadeExchangeMessageInItsOneSpellingIsRead(t *testing.T) {
	for _, m := range []exnParts{
		{q: `{}`, a: `{}`, e: `{}`},
		{rp: spellingRecipient, q: `{"x":[1,-2,true,null,"y"]}`,
			a: `{"i":"` + spellingRecipient + `","w":"a < b & c > d é \\\" \\\\ \\n","o":{"k":[{}]}}`, e: `{}`},
	} {
		if _, err := VerifyExchangeSigned(handMadeExchange(t, m)); err != nil {
			t.Fatalf("a message in its one spelling was refused: %v", err)
		}
	}
}

func TestExchangeContentInAnotherSpellingIsRefused(t *testing.T) {
	for _, c := range []struct {
		name          string
		q, a          string
		keripyRefuses bool
	}{
		{"an escaped solidus in a", `{}`, `{"w":"a\/b"}`, true},
		{"the number 1e0 in a", `{}`, `{"n":1e0}`, true},
		{"the number -0 in a", `{}`, `{"n":-0}`, true},
		{"bytes that are not UTF-8 in a", `{}`, "{\"w\":\"\xff\xfe\"}", true},
		{"a field named twice in a", `{}`, `{"k":"x","k":"y"}`, true},
		{"a field named twice inside an object in a", `{}`, `{"o":{"k":1,"k":2}}`, true},
		{"half a surrogate pair in a", `{}`, `{"w":"\ud800"}`, true},
		{"a string for a", `{}`, `"x"`, true},
		{"an escaped letter in a", `{}`, `{"w":"\u0041"}`, true},
		{"an escaped < in a", `{}`, `{"w":"\u003c"}`, true},
		{"an escaped accented letter in a", `{}`, `{"w":"\u00e9"}`, true},
		{"a surrogate pair escaped in a", `{}`, `{"w":"\ud83d\ude00"}`, true},
		{"an empty array for a", `{}`, `[]`, false},
		{"null for a", `{}`, `null`, false},
		{"null for q", `null`, `{}`, false},
		{"an array for q", `[1]`, `{}`, false},
		{"an escaped letter in q", `{"x":"\u0041"}`, `{}`, true},
		{"the number 1e0 in q", `{"n":1e0}`, `{}`, true},
		{"a field named twice in q", `{"k":1,"k":2}`, `{}`, true},
		// keripy takes 1.0 and writes it back as 1.0; keri-go carries no
		// fractions, so it refuses a message that has one (stricter than keripy).
		{"the number 1.0 in a", `{}`, `{"n":1.0}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := VerifyExchangeSigned(handMadeExchange(t, exnParts{q: c.q, a: c.a, e: `{}`})); err == nil {
				if c.keripyRefuses {
					t.Fatal("a message keripy refuses was taken")
				}
				t.Fatal("a second spelling of a message was taken")
			}
		})
	}
}

// Go keeps the last of two fields with one name and other readers the first,
// so content that names the recipient twice could satisfy the check on rp with
// one `i` and show a reader the other. A field named twice is refused (keripy
// refuses this message too), so the recipient a reader sees is the one checked.
func TestContentNamingItsRecipientTwiceIsRefused(t *testing.T) {
	stream := handMadeExchange(t, exnParts{rp: spellingRecipient, q: `{}`, e: `{}`,
		a: `{"i":"EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","i":"` + spellingRecipient + `"}`})
	if _, err := VerifyExchangeSigned(stream); err == nil {
		t.Fatal("content that names a second recipient before the real one was taken")
	}
}

// keri-go does not read embedded events. keripy takes each of these, and would
// act on the events; keri-go refuses them rather than return the message
// without what it carried. BuildExchange always writes e as {}.
func TestAnExchangeMessageCarryingEmbeddedEventsIsRefused(t *testing.T) {
	for name, e := range map[string]string{
		"an embedded event": `{"evt":{"v":"x"},"d":"x"}`,
		"null":              `null`,
		"an array":          `[]`,
	} {
		if _, err := VerifyExchangeSigned(handMadeExchange(t, exnParts{q: `{}`, a: `{}`, e: e})); err == nil {
			t.Errorf("a message whose e is %s was taken", name)
		}
	}
}

// keripy does not check dt; keri-go holds it to the one form keripy writes.
func TestAnExchangeDateInAnotherFormIsRefused(t *testing.T) {
	key := exchangeKey("a")
	sender, _ := MatterQB64(CodeEd25519N, key.Public().(ed25519.PublicKey))
	for _, dt := range []string{
		"yesterday",
		"2026-11-14T12:00:00+00:00",
		"2026-11-14T12:00:00.000000Z",
		"2026-11-14 12:00:00.000000+00:00",
		"2026-13-40T12:00:00.000000+00:00",
	} {
		if _, err := VerifyExchangeSigned(handMadeExchange(t, exnParts{dt: dt, q: `{}`, a: `{}`, e: `{}`})); err == nil {
			t.Errorf("a message dated %q was taken", dt)
		}
		if _, err := BuildExchange(ExchangeInput{Sender: sender, DT: dt, Route: "/r"}); err == nil {
			t.Errorf("a message dated %q was built", dt)
		}
	}
}

// BuildExchange runs Data and Modifiers through the same rule the reader uses:
// what has no keripy spelling is refused, and what has one is written in it.
func TestBuildExchangeWritesContentInKeripysSpellingOrRefusesIt(t *testing.T) {
	key := exchangeKey("a")
	sender, _ := MatterQB64(CodeEd25519N, key.Public().(ed25519.PublicKey))
	build := func(q, data string) ([]byte, error) {
		return BuildExchange(ExchangeInput{Sender: sender, Recipient: spellingRecipient, DT: spellingDT,
			Route: "/r", Modifiers: json.RawMessage(q), Data: json.RawMessage(data)})
	}
	for _, c := range []struct{ name, q, data string }{
		{"a field named twice", ``, `{"k":1,"k":2}`},
		{"a field named twice inside an object", ``, `{"o":{"k":1,"k":2}}`},
		{"bytes that are not UTF-8", ``, "{\"w\":\"\xff\"}"},
		{"half a surrogate pair", ``, `{"w":"\udc00"}`},
		{"the number 1e0", ``, `{"n":1e0}`},
		{"the number -0", ``, `{"n":-0}`},
		{"the number 1.5", ``, `{"n":1.5}`},
		{"content that is an array", ``, `[]`},
		{"content that is null", ``, `null`},
		{"content with something after it", ``, `{} {}`},
		{"the recipient named in the content", ``, `{"i":"` + spellingRecipient + `"}`},
		{"modifiers that are an array", `[1]`, `{}`},
		{"modifiers with a field named twice", `{"k":1,"k":2}`, `{}`},
	} {
		if _, err := build(c.q, c.data); err == nil {
			t.Errorf("built a message from %s", c.name)
		}
	}
	plain, err := build(`{"x":"/"}`, `{"w":"a/b A é 😀","o":{"n":[1,2]}}`)
	if err != nil {
		t.Fatal(err)
	}
	respelled, err := build("{ \"x\" : \"\\/\" }", "{ \"w\": \"a\\/b \\u0041 \\u00e9 \\ud83d\\ude00\",\n \"o\": {\"n\": [1, 2]} }")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, respelled) {
		t.Fatalf("one message built in two spellings:\n%s\n%s", plain, respelled)
	}
	if !strings.Contains(string(plain), `"q":{"x":"/"},"a":{"i":"`+spellingRecipient+`","w":"a/b A é 😀","o":{"n":[1,2]}}`) {
		t.Fatalf("not keripy's spelling: %s", plain)
	}
	if _, err := VerifyExchange(plain); err != nil {
		t.Fatalf("what BuildExchange wrote was not read: %v", err)
	}
}
