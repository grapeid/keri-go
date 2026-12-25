package keri

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"testing"
)

// aWitness is a witness's identifier and its indexed signature over an event.
type aWitness struct {
	key  ed25519.PrivateKey
	name string
}

func threeWitnesses() (ws []aWitness, names []string) {
	for i := byte(1); i <= 3; i++ {
		key := ed25519.NewKeyFromSeed(append(make([]byte, ed25519.SeedSize-1), i))
		raw := append([]byte{0}, key[32:]...)
		w := aWitness{key, "B" + base64.RawURLEncoding.EncodeToString(raw)[1:]}
		ws, names = append(ws, w), append(names, w.name)
	}
	return ws, names
}

func (w aWitness) signs(t *testing.T, raw []byte, place int) string {
	t.Helper()
	sig, err := EncodeIndexedSignature(ed25519.Sign(w.key, raw), SignaturePlace{Index: place, Ondex: place})
	if err != nil {
		t.Fatal(err)
	}
	return "-BAB" + sig
}

// aWitnessedLog is an inception naming three witnesses, two of which must sign,
// then an interaction, a rotation that changes no witness, and an interaction.
// The first two witnesses sign each event but the last, which only one signs.
func aWitnessedLog(t *testing.T) (log [][]byte, names []string) {
	t.Helper()
	a, b, c := newRotKey(t, 'a'), newRotKey(t, 'b'), newRotKey(t, 'c')
	ws, names := threeWitnesses()
	two := 2
	add := func(raw []byte, err error, by rotKey, signing int) *Event {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		m := handMessage(t, raw, placedSig{key: by, code: "A"})
		for place := 0; place < signing; place++ {
			m = append(m, ws[place].signs(t, raw, place)...)
		}
		log = append(log, m)
		ev, err := ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	raw, err := BuildInception(InceptionInput{Keys: pubsOf(a), NextDigests: digestsOf(b), Witnesses: names, Toad: &two})
	icp := add(raw, err, a, 2)
	raw, err = BuildInteraction(InteractionInput{Prefix: icp.Identifier, SN: 1, PriorSAID: icp.SAID})
	ixn := add(raw, err, a, 2)
	raw, err = BuildRotation(RotationInput{Prefix: icp.Identifier, SN: 2, PriorSAID: ixn.SAID, Keys: pubsOf(b),
		NextDigests: digestsOf(c), PriorWitnesses: names, Toad: &two})
	rot := add(raw, err, b, 2)
	raw, err = BuildInteraction(InteractionInput{Prefix: icp.Identifier, SN: 3, PriorSAID: rot.SAID})
	add(raw, err, b, 1)
	return log, names
}

// The events that share a witness list share one slice of it, over a rotation
// that changes no witness too.
func TestEventsShareTheirWitnessList(t *testing.T) {
	log, names := aWitnessedLog(t)
	got, err := ValidateSignedKEL(log)
	if err != nil {
		t.Fatal(err)
	}
	for sn, w := range got.Witnessing {
		if !slices.Equal(w.Witnesses, names) || !slices.Equal(got.StateAt(uint64(sn)).Witnesses(), names) {
			t.Fatalf("event %d names the witnesses %v, want %v", sn, w.Witnesses, names)
		}
		if &w.Witnesses[0] != &got.Witnessing[0].Witnesses[0] {
			t.Errorf("event %d has a copy of the list the inception set", sn)
		}
	}
}

// What a caller writes to a reported list changes no answer: not the key state,
// and not how many witnesses signed an event.
func TestAReportedWitnessListIsNotJudgedBy(t *testing.T) {
	log, names := aWitnessedLog(t)
	for sn, wantSigned := range []int{2, 2, 2, 1} {
		// The second witness renamed as the first, and as nobody.
		for _, written := range []string{names[0], "nobody"} {
			got, err := ValidateSignedKEL(log)
			if err != nil {
				t.Fatal(err)
			}
			got.Witnessing[0].Witnesses[1] = written
			if !slices.Equal(got.State().Witnesses(), names) {
				t.Fatal("writing to a reported list changed the key state")
			}
			again, err := got.Admit(log[sn])
			if err != nil {
				t.Fatal(err)
			}
			w := again.Log.Witnessing[sn]
			if len(w.Signed) != wantSigned || w.Met != (wantSigned == 2) {
				t.Errorf("event %d, with %q written: %d witnesses signed and met is %v, want %d",
					sn, written, len(w.Signed), w.Met, wantSigned)
			}
		}
	}
}

// Two callers who append to the lists of two events each have their own list.
func TestAppendingToAReportedListTouchesNoOther(t *testing.T) {
	log, _ := aWitnessedLog(t)
	got, err := ValidateSignedKEL(log)
	if err != nil {
		t.Fatal(err)
	}
	x := append(got.Witnessing[0].Witnesses, "x")
	y := append(got.Witnessing[1].Witnesses, "y")
	if x[3] != "x" || y[3] != "y" {
		t.Errorf("the appended names are %q and %q", x[3], y[3])
	}
	if list := reportedList(make([]string, 5, 8)); cap(list) != 5 {
		t.Errorf("a list of 5 has room for %d", cap(list))
	}
}
