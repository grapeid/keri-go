package keri

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Exchange messages — one identity saying something to another.
//
// An exchange message (`exn`) is KERI's own message for peer to peer traffic:
// it names who sends it (i), who it is for (rp), the message it follows (p),
// when it was made (dt), how to read it (r), and carries the content (a). Its
// identifier (d) is a digest of the message, so it cannot be altered, and it is
// signed by its sender, so it can be kept and shown to anybody. It is not part
// of a key event log: nothing here adds to any identity's history.
//
// The bytes are keripy's `exchanging.exchange` byte for byte (the field order
// v t d i rp p dt r q a e, no white space), and a keripy `Exchanger` accepts
// the signed form this package makes. exchange_test.go holds both to that with
// vectors keripy built, and vectors/generate_exchange_vectors.py, which writes
// them, has keripy itself take each signed message and refuse each altered one.
//
// WHAT IS NOT READ. The message this follows (p) is carried as an opaque
// value: it is not checked to be an identifier and the chain is not followed.
// Neither is rp checked to be an identifier; keripy checks neither. Embedded
// events (e) are not read, so a message carrying any is refused. Where this
// package is stricter than keripy (the date's form, numbers with a fraction, a
// second attachment group), it says so where it refuses.
//
// WHO SIGNS. The signature that keripy accepts for a sender is one made by the
// key of the identifier in `i`. For a sender that cannot sign with its
// identity's own key log key at the moment it speaks, the sender's identifier
// is a NON-TRANSFERABLE one (an Ed25519 key that is its own identifier, code B)
// and the attached signature is a non-transferable couple: the identifier and
// the signature, which keripy checks with nothing else. What binds that
// identifier to an identity with a key log is the caller's business, and is
// not decided here.

const (
	ilkExchange = "exn"

	// maxExchangeSize bounds a message this package will read. The length is
	// declared in the message itself, and a reader that believed any declared
	// length could be made to read without end.
	maxExchangeSize = 1 << 20
)

// exnWire is an exchange message in the order the message carries it.
type exnWire struct {
	V  string          `json:"v"`
	T  string          `json:"t"`
	D  string          `json:"d"`
	I  string          `json:"i"`
	RP string          `json:"rp"`
	P  string          `json:"p"`
	DT string          `json:"dt"`
	R  string          `json:"r"`
	Q  json.RawMessage `json:"q"`
	A  json.RawMessage `json:"a"`
	E  json.RawMessage `json:"e"`
}

// ExchangeInput is what the sender of an exchange message states.
type ExchangeInput struct {
	// Sender is the identifier that signs it, as CESR.
	Sender string
	// Recipient is who it is for: an identifier, in the CESR form, or empty
	// for a message to nobody in particular. A message with a recipient has it
	// named in its content too (`a.i`), as keripy writes it.
	Recipient string
	// Prior is the identifier (d) of the exchange message this one follows, or
	// empty when it follows none.
	Prior string
	// DT is when it was made, as keripy writes a date: ISO 8601 with
	// microseconds and an offset, for example 2026-11-14T12:00:00.000000+00:00.
	// A date in any other form is refused.
	DT string
	// Route says how to read the content.
	Route string
	// Modifiers is `q`, what a request carries beside its content: a JSON
	// object, or nil for an empty one. It is written in keripy's spelling, or
	// refused when it has none (see canonicalJSONObject).
	Modifiers json.RawMessage
	// Data is the content: a JSON object already in the order it is to take.
	// It follows `i` (the recipient) in `a`, and may not itself carry one. It
	// is written in keripy's spelling, or refused when it has none: a field
	// named twice, a number that is not an integer in its one spelling, or a
	// string that is not text (see canonicalJSONObject).
	Data json.RawMessage
}

// BuildExchange assembles an exchange message and its identifier.
func BuildExchange(in ExchangeInput) ([]byte, error) {
	if in.Sender == "" {
		return nil, fmt.Errorf("an exchange message must say who sends it")
	}
	if in.Route == "" {
		return nil, fmt.Errorf("an exchange message must carry a route, or a recipient cannot know how to read it")
	}
	if err := checkExchangeDT(in.DT); err != nil {
		return nil, err
	}
	if strings.ContainsAny(in.Sender+in.Recipient+in.Prior+in.DT+in.Route+string(in.Modifiers)+string(in.Data), lineSeparators) {
		return nil, fmt.Errorf("an exchange message does not carry U+2028 or U+2029: Go writes them as escapes and keripy as themselves, so the bytes would not be keripy's")
	}
	q := json.RawMessage(`{}`)
	if len(in.Modifiers) != 0 {
		var err error
		if q, err = canonicalJSONObject(in.Modifiers, "the modifiers (q)"); err != nil {
			return nil, err
		}
	}
	a, err := exchangeAttributes(in.Recipient, in.Data)
	if err != nil {
		return nil, err
	}
	w := exnWire{
		V:  placeholderVersionString(ProtocolKERI, V1),
		T:  ilkExchange,
		D:  saidDummy(),
		I:  in.Sender,
		RP: in.Recipient,
		P:  in.Prior,
		DT: in.DT,
		R:  in.Route,
		Q:  q,
		A:  a,
		E:  json.RawMessage(`{}`),
	}
	dummy, err := serializeVersioned(w, ProtocolKERI, V1)
	if err != nil {
		return nil, err
	}
	said, err := saidOf(dummy)
	if err != nil {
		return nil, err
	}
	w.D = said
	return serializeVersioned(w, ProtocolKERI, V1)
}

// exchangeAttributes writes `a`: the recipient first when there is one, then
// the content, as keripy does (`attrs['i'] = recipient; attrs |= payload`).
func exchangeAttributes(recipient string, data json.RawMessage) (json.RawMessage, error) {
	var attrs jsonObject
	if recipient != "" {
		if err := attrs.setString("i", recipient); err != nil {
			return nil, err
		}
	}
	if len(data) != 0 {
		canon, err := canonicalJSONObject(data, "the content (a)")
		if err != nil {
			return nil, err
		}
		payload, err := parseJSONObject(canon)
		if err != nil {
			return nil, err
		}
		if recipient != "" && payload.index("i") >= 0 {
			return nil, fmt.Errorf("the content of an exchange message does not carry its own recipient (i): the recipient is named for it")
		}
		attrs = append(attrs, payload...)
	}
	if len(attrs) == 0 {
		return json.RawMessage(`{}`), nil
	}
	return attrs.MarshalJSON()
}

// lineSeparators are the two characters Go's JSON encoder writes as escapes and
// keripy writes as themselves. A message holding either would be bytes keripy
// does not produce, so it is refused rather than built differently.
const lineSeparators = "\u2028\u2029"

// exchangeDT is the one form of a date keripy writes: ISO 8601 with
// microseconds and an offset, as keripy's `helping.nowIso8601` makes it.
var exchangeDT = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}[+-][0-9]{2}:[0-9]{2}$`)

// checkExchangeDT refuses a date in any other form. keripy does not check `dt`
// at all, so this is stricter than keripy: a message whose date is not in the
// form keripy writes is refused here even when keripy would take it.
func checkExchangeDT(dt string) error {
	if !exchangeDT.MatchString(dt) {
		return fmt.Errorf("an exchange message's date (dt) is ISO 8601 with microseconds and an offset, "+
			"for example 2026-11-14T12:00:00.000000+00:00, not %q", dt)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000000-07:00", dt); err != nil {
		return fmt.Errorf("an exchange message's date (dt) is not a date: %w", err)
	}
	return nil
}

// exchangeInteger is the one spelling Python gives an integer. A number in any
// other spelling (1e0, -0, 01) is refused, because keripy reads it and writes it
// back differently. A number with a fraction or exponent is refused too: keripy
// writes a float as Python's repr does, which this package does not copy.
var exchangeInteger = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// jsonFrame is an object or array canonicalJSONObject is inside.
type jsonFrame struct {
	object  bool
	n       int             // values written so far
	keys    map[string]bool // field names seen, for an object
	wantKey bool            // an object expecting a field name or its end
}

// canonicalJSONObject writes a JSON object as keripy writes it, or refuses it.
// It is the one rule for the q and a fields: BuildExchange writes what it
// returns, and VerifyExchange refuses a message whose q or a is not already
// exactly what it returns, so each has one spelling.
//
// keripy's spelling is Python's json.dumps with ensure_ascii=False and no white
// space: members in the order given, a string with only ", \ and control
// characters escaped (Go's encoder, with HTML escaping off, writes every string
// the same way, U+2028 and U+2029 aside), and an integer in decimal.
//
// Refused, at any depth: a top value that is not an object; a field named
// twice (readers disagree on which one counts, so the content would say two
// things, keripy refuses it); a number that is not an integer in its one
// spelling; bytes that are not UTF-8, or a \u escape that is half a surrogate
// pair (neither is text, and keripy refuses both); U+2028 and U+2029.
//
// A string escape keripy does not write (\/ or \u0041) is rewritten, not
// refused: a builder gets keripy's bytes, and a reader, which compares, refuses
// the other spelling.
func canonicalJSONObject(raw []byte, what string) (json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%s of an exchange message is not UTF-8", what)
	}
	if bytes.ContainsAny(raw, lineSeparators) {
		return nil, fmt.Errorf("%s of an exchange message carries U+2028 or U+2029, which keripy and this package would spell differently", what)
	}
	if err := refuseLoneSurrogates(raw); err != nil {
		return nil, fmt.Errorf("%s of an exchange message: %w", what, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	var stack []*jsonFrame
	// done counts a finished value in whatever holds it, and reports whether
	// that finished the outermost object.
	done := func() bool {
		if len(stack) == 0 {
			return true
		}
		f := stack[len(stack)-1]
		f.n++
		if f.object {
			f.wantKey = true
		}
		return false
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%s of an exchange message is not JSON: %w", what, err)
		}
		if len(stack) == 0 && out.Len() == 0 {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return nil, fmt.Errorf("%s of an exchange message is a JSON object", what)
			}
		}
		var top *jsonFrame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			out.WriteByte(byte(d))
			stack = stack[:len(stack)-1]
			if done() {
				break
			}
			continue
		}
		if top != nil && top.wantKey {
			name, ok := tok.(string)
			if !ok {
				return nil, fmt.Errorf("%s of an exchange message is not JSON", what)
			}
			if top.keys[name] {
				return nil, shortError(fmt.Errorf("%s of an exchange message names the field %q twice, so readers would disagree on what it says", what, name))
			}
			top.keys[name] = true
			if top.n > 0 {
				out.WriteByte(',')
			}
			k, err := marshalCanonical(name)
			if err != nil {
				return nil, err
			}
			out.Write(k)
			out.WriteByte(':')
			top.wantKey = false
			continue
		}
		if top != nil && !top.object && top.n > 0 {
			out.WriteByte(',')
		}
		switch v := tok.(type) {
		case json.Delim:
			out.WriteByte(byte(v))
			stack = append(stack, &jsonFrame{object: v == '{', wantKey: v == '{', keys: map[string]bool{}})
			continue
		case json.Number:
			if !exchangeInteger.MatchString(string(v)) {
				return nil, shortError(fmt.Errorf("%s of an exchange message holds the number %s: only an integer in its one spelling is carried", what, v))
			}
			out.WriteString(string(v))
		case string:
			b, err := marshalCanonical(v)
			if err != nil {
				return nil, err
			}
			out.Write(b)
		case bool:
			out.WriteString(strconv.FormatBool(v))
		case nil:
			out.WriteString("null")
		}
		done()
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s of an exchange message has something after it", what)
	}
	return out.Bytes(), nil
}

// refuseLoneSurrogates refuses a \u escape for half a surrogate pair with no
// other half. Go's decoder reads one as U+FFFD without saying so; Python reads
// it as a lone surrogate that it then cannot write as UTF-8.
func refuseLoneSurrogates(raw []byte) error {
	hex4 := func(i int) (rune, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 32)
		return rune(n), err == nil
	}
	in := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case !in:
			in = c == '"'
		case c == '"':
			in = false
		case c == '\\':
			r, ok := hex4(i)
			if !ok {
				i++ // a two-character escape
				continue
			}
			switch {
			case r >= 0xD800 && r < 0xDC00:
				if lo, ok := hex4(i + 6); ok && lo >= 0xDC00 && lo < 0xE000 {
					i += 11
					continue
				}
				return fmt.Errorf("a string holds half a surrogate pair, which is not text")
			case r >= 0xDC00 && r < 0xE000:
				return fmt.Errorf("a string holds half a surrogate pair, which is not text")
			}
			i += 5
		}
	}
	return nil
}

// Exchange is what a reader gets out of an exchange message.
type Exchange struct {
	SAID      string
	Sender    string
	Recipient string
	// Prior is `p` as carried: an opaque value, not checked to be an
	// identifier, and the message it names is not looked for.
	Prior     string
	DT        string
	Route     string
	Modifiers json.RawMessage
	// Data is `a` exactly as carried: the recipient (when there is one) and
	// then the content.
	Data json.RawMessage
	// Raw is the message as read, which is what its signature covers.
	Raw []byte
}

// VerifyExchange checks that a message is one exchange message in its one
// form, and that its identifier is the digest of it, and returns what it says.
//
// It does not check a signature or know who the sender is: whoever vouches for
// the sender does that (VerifyExchangeSigned).
//
// The form is checked by building it again. A message read here has exactly the
// fields keripy writes, in its order, with no white space and nothing after
// it, so there is one spelling of every message and a copy that spells it
// otherwise is refused, not read as equal.
func VerifyExchange(raw []byte) (*Exchange, error) {
	if len(raw) == 0 || len(raw) > maxExchangeSize {
		return nil, fmt.Errorf("this is not an exchange message: it is %d bytes", len(raw))
	}
	if bytes.ContainsAny(raw, lineSeparators) {
		return nil, fmt.Errorf("an exchange message does not carry U+2028 or U+2029, which keripy and this package would spell differently")
	}
	var w exnWire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("this is not a readable exchange message: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("an exchange message has nothing after it")
	}
	if w.T != ilkExchange {
		return nil, shortError(fmt.Errorf("this is a %q message, not an exchange message", w.T))
	}
	if w.D == "" || w.I == "" || w.R == "" || w.DT == "" {
		return nil, fmt.Errorf("an exchange message carries an identifier, a sender, a route and a date")
	}
	if len(w.Q) == 0 || len(w.A) == 0 || len(w.E) == 0 {
		return nil, fmt.Errorf("an exchange message carries q, a and e")
	}
	if err := checkExchangeDT(w.DT); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		raw  json.RawMessage
		what string
	}{{w.Q, "the modifiers (q)"}, {w.A, "the content (a)"}} {
		canon, err := canonicalJSONObject(f.raw, f.what)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(canon, f.raw) {
			return nil, shortError(fmt.Errorf("%s of the exchange message is not in its one spelling: keripy writes it %s", f.what, canon))
		}
	}
	// Embedded events are not read here, and a message that carries some is
	// refused rather than read without them: what is signed is read whole or
	// not at all.
	if string(w.E) != "{}" {
		return nil, fmt.Errorf("an exchange message read here carries no embedded events: e is {}")
	}
	again := w
	again.D = saidDummy()
	dummy, err := serializeVersioned(again, ProtocolKERI, V1)
	if err != nil {
		return nil, err
	}
	said, err := saidOf(dummy)
	if err != nil {
		return nil, err
	}
	if said != w.D {
		return nil, fmt.Errorf("the exchange message does not match its own identifier, so it has been "+
			"altered since it was made: it says %s and computes to %s", w.D, said)
	}
	again.D = w.D
	canon, err := serializeVersioned(again, ProtocolKERI, V1)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, raw) {
		return nil, fmt.Errorf("the exchange message is not in its one form (field order, white space or a size that is not its own)")
	}
	recipient := w.RP
	if recipient != "" {
		// a has no field named twice (canonicalJSONObject refused that above),
		// so there is one `i` for every reader to find.
		a, err := parseJSONObject(w.A)
		if err != nil {
			return nil, fmt.Errorf("the content of the exchange message is not a JSON object: %w", err)
		}
		if named, ok := a.getString("i"); !ok || named != recipient {
			return nil, fmt.Errorf("an exchange message for a recipient names the same one in its content")
		}
	}
	return &Exchange{SAID: w.D, Sender: w.I, Recipient: w.RP, Prior: w.P, DT: w.DT,
		Route: w.R, Modifiers: w.Q, Data: w.A, Raw: raw}, nil
}

// SignExchange makes the signed form of an exchange message whose sender is a
// non-transferable identifier (the verifying key itself, code B): the message,
// then one non-transferable couple of the sender and its signature over the
// message, the form keripy's `Exchanger` reads.
func SignExchange(raw []byte, key ed25519.PrivateKey) ([]byte, error) {
	ex, err := VerifyExchange(raw)
	if err != nil {
		return nil, err
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("an exchange message is signed with an Ed25519 key")
	}
	sender, err := MatterQB64(CodeEd25519N, pub)
	if err != nil {
		return nil, err
	}
	if ex.Sender != sender {
		return nil, shortError(fmt.Errorf("the key does not belong to the message's sender, %s", ex.Sender))
	}
	cigar, err := MatterQB64(CodeEd25519Sig, ed25519.Sign(key, raw))
	if err != nil {
		return nil, err
	}
	att, err := AttachReceiptCouples([]ReceiptCouple{{Witness: sender, CigarQB64: cigar}})
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), raw...), att...), nil
}

// SignedExchange is a signed exchange message as read.
type SignedExchange struct {
	Exchange
	// Signature is the raw Ed25519 signature the sender made over Raw.
	Signature []byte
}

// VerifyExchangeSigned reads a signed exchange message whose sender is a
// non-transferable identifier and checks it, as keripy does: the message is in
// its one form and carries its own identifier, it has exactly one attachment,
// a non-transferable couple, and the couple is the sender's own key and a
// signature by it that holds over the message.
//
// A message whose sender is a transferable identifier, or that carries
// anything else attached, is refused: that is not the form this checks, and
// accepting part of what a message says is how the rest of it gets believed.
// That is stricter than keripy 1.3.6 in one place: keripy takes a message with
// a second attachment group after the couple, and this refuses it.
func VerifyExchangeSigned(stream []byte) (*SignedExchange, error) {
	if len(stream) > maxExchangeSize+1024 {
		return nil, fmt.Errorf("this is not a signed exchange message: it is too long")
	}
	event, attached, err := splitStream(stream)
	if err != nil {
		return nil, err
	}
	ex, err := VerifyExchange(event)
	if err != nil {
		return nil, err
	}
	groups, err := parseAttachments(attached)
	if err != nil {
		return nil, err
	}
	if len(groups) != 1 || groups[0].Counter != CounterNonTransReceiptCouples ||
		len(groups[0].Couples) != 1 || len(groups[0].Sigs) != 0 {
		return nil, fmt.Errorf("a signed exchange message carries one attachment: the sender's signature as a non-transferable couple")
	}
	c := groups[0].Couples[0]
	if !strings.HasPrefix(ex.Sender, CodeEd25519N) {
		return nil, fmt.Errorf("the sender of this message is not a non-transferable identifier, so its own key is not what signed it")
	}
	if c.Signer != ex.Sender {
		return nil, fmt.Errorf("the signature is not by the message's sender")
	}
	pub, err := MatterRaw(CodeEd25519N, ex.Sender, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("the sender is not an Ed25519 key: %w", err)
	}
	sig, err := MatterRaw(CodeEd25519Sig, c.Sig, ed25519.SignatureSize)
	if err != nil {
		return nil, fmt.Errorf("the signature is not an Ed25519 signature: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), ex.Raw, sig) {
		return nil, fmt.Errorf("the signature does not hold over the message")
	}
	return &SignedExchange{Exchange: *ex, Signature: sig}, nil
}
