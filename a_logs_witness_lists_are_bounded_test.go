package keri

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"testing"
)

func witnessNamed(i int) string {
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint64(seed, uint64(i)+1)
	key := ed25519.NewKeyFromSeed(seed)
	return "B" + base64.RawURLEncoding.EncodeToString(append([]byte{0}, key[32:]...))[1:]
}

// An identity with twenty witnesses that changes one of them at each of 1,000
// rotations verifies, and its log has used 2 in 100 of what the lists may hold.
func TestALogThatOftenChangesItsWitnessesVerifies(t *testing.T) {
	const changes = 1000
	keys := make([]rotKey, 2)
	for i := range keys {
		keys[i] = newRotKey(t, byte('a'+i))
	}
	list := make([]string, 20)
	for i := range list {
		list[i] = witnessNamed(i)
	}
	raw, err := BuildInception(InceptionInput{Keys: pubsOf(keys[0]), NextDigests: digestsOf(keys[1]), Witnesses: list})
	if err != nil {
		t.Fatal(err)
	}
	log := [][]byte{handMessage(t, raw, placedSig{key: keys[0], code: "A"})}
	ev, err := ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	prefix := ev.Identifier
	for sn := 1; sn <= changes; sn++ {
		by, next := keys[sn%2], keys[(sn+1)%2]
		added := witnessNamed(len(list) + sn)
		raw, err := BuildRotation(RotationInput{Prefix: prefix, SN: sn, PriorSAID: ev.SAID, Keys: pubsOf(by),
			NextDigests: digestsOf(next), PriorWitnesses: list, Cuts: list[:1], Adds: []string{added}})
		if err != nil {
			t.Fatal(err)
		}
		if ev, err = ParseEvent(raw); err != nil {
			t.Fatal(err)
		}
		log = append(log, handMessage(t, raw, placedSig{key: by, code: "A"}))
		list = append(slices.Clone(list[1:]), added)
	}
	got, err := ValidateSignedKEL(log)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.State().Witnesses(), list) {
		t.Error("the last list is not the one in force")
	}
	if n := got.State().witnessNames; n != 20*(changes+1) || n*50 > mostWitnessNames {
		t.Errorf("the lists hold %d names together, want %d", n, 20*(changes+1))
	}
}

// The names of a log's witness lists are added up, each list whole: the last
// name within the bound is taken and the next is not, by every check that
// follows a log from a state.
func TestTheNamesOfALogsWitnessListsAreCounted(t *testing.T) {
	h := newHistory(t)
	first := h.verified()
	if n := first.State().witnessNames; n != 0 {
		t.Fatalf("a log with no witness holds %d names", n)
	}
	keys, next, err := h.k.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{witnessNamed(1), witnessNamed(2), witnessNamed(3)}
	raw, err := BuildRotation(RotationInput{Prefix: h.prefix, Keys: keys, PriorSAID: h.saids[0], SN: 1,
		NextDigests: next, Adds: names})
	if err != nil {
		t.Fatal(err)
	}
	message := h.sign(raw)

	first.State().witnessNames = mostWitnessNames - 3
	v, err := VerifyEvent(first.State(), message)
	if err != nil {
		t.Fatalf("a list within the bound is refused: %v", err)
	}
	if v.State.witnessNames != mostWitnessNames || !slices.Equal(v.State.Witnesses(), names) {
		t.Errorf("%d names are counted and %d witnesses in force", v.State.witnessNames, len(v.State.Witnesses()))
	}

	first.State().witnessNames = mostWitnessNames - 2
	_, verified := VerifyEvent(first.State(), message)
	_, admitted := first.Admit(message)
	for by, err := range map[string]error{"VerifyEvent": verified, "Admit": admitted} {
		faultKind(t, err, FaultTooManyWitnessNames)
		if n := len(err.(*ValidationError).Faults); n != 1 {
			t.Errorf("%s names %d faults, want the one: %v", by, n, err)
		}
	}
}

// An event that names no witness adds nothing to the count.
func TestAnEventThatChangesNoWitnessCountsNoNames(t *testing.T) {
	log, names := aWitnessedLog(t)
	got, err := ValidateSignedKEL(log)
	if err != nil {
		t.Fatal(err)
	}
	for sn := range log {
		if n := got.StateAt(uint64(sn)).witnessNames; n != len(names) {
			t.Errorf("%d names are counted at event %d, want %d", n, sn, len(names))
		}
	}
}
