package keri

import (
	"fmt"
	"strings"
	"testing"
)

// allocations is how many allocations do makes: a measure of its work that is
// the same on every machine.
func allocations(do func()) float64 { return testing.AllocsPerRun(5, do) }

// aFew is how far two counts of the same work may lie apart: the race detector
// adds some of its own. One allocation for each of 2,000 entries is far above.
const aFew = 100

// The weighted sets nobody signed cost nothing to add up: a threshold of 2,000
// sets takes the work one of 20 takes when the same one key signed.
func TestOnlyTheSetsSomebodySignedAreAddedUp(t *testing.T) {
	work := func(sets int) float64 {
		th, err := parseThreshold([]byte(`["1"` + strings.Repeat(`,{"1/2":["1/2","1/2"]}`, sets) + `]`))
		if err != nil {
			t.Fatal(err)
		}
		if !th.satisfiedBy(map[int]bool{0: true}) || !th.satisfiedBy(map[int]bool{1: true, 2: true, 3: true, 4: true}) ||
			th.satisfiedBy(map[int]bool{1: true, 2: true}) || th.satisfiedBy(map[int]bool{1: true, 3: true}) {
			t.Fatalf("a threshold of %d sets is judged wrongly", sets)
		}
		return allocations(func() { th.satisfiedBy(map[int]bool{0: true}) })
	}
	if few, many := work(20), work(2000); many > few+aFew {
		t.Errorf("one signature under 2,000 sets takes %v allocations, and %v under 20", many, few)
	}
}

// A rotation of one key is held to a commitment of 2,000 keys with the work one
// of 20 takes, and the refusal names the first of them and counts the rest.
func TestARotationIsHeldToALongCommitmentByItsOwnKeys(t *testing.T) {
	a, b := newRotKey(t, 'a'), newRotKey(t, 'b')
	ev := &Event{Keys: pubsOf(a)}
	th, err := parseThreshold([]byte(`"1"`))
	if err != nil {
		t.Fatal(err)
	}
	committed := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("E%043d", i)
		}
		return out
	}
	refusal := func(n int) string {
		fs := &faults{}
		checkPrecommitment(fs, ev, committed(n), th)
		faultKind(t, fs.err(), FaultKeyNotPrecommitted)
		return fs.list[0].Detail
	}
	if got := refusal(15); !strings.Contains(got, committed(15)[14]+")") || strings.Contains(got, "more") {
		t.Errorf("a commitment of 15 keys is not named whole: %s", got)
	}
	got := refusal(2000)
	if strings.Count(got, "E0") != 15 || !strings.Contains(got, " and 1985 more)") ||
		!strings.HasSuffix(got, "cannot take over this identity") {
		t.Errorf("a commitment of 2,000 keys is described as: %s", got)
	}
	// One key that opens two of the places, the last of them.
	for _, places := range [][]int{{0}, {1999}, {7, 1999}} {
		list := committed(2000)
		for _, p := range places {
			list[p] = digestsOf(a)[0]
		}
		fs := &faults{}
		checkPrecommitment(fs, ev, list, th)
		if err := fs.err(); err != nil {
			t.Errorf("the key committed to at %v opens nothing: %.200v", places, err)
		}
	}
	list := committed(2000)
	list[5] = digestsOf(b)[0]
	fs := &faults{}
	checkPrecommitment(fs, ev, list, th)
	faultKind(t, fs.err(), FaultKeyNotPrecommitted)

	work := func(n int) float64 {
		list := committed(n)
		return allocations(func() { checkPrecommitment(&faults{}, ev, list, th) })
	}
	if few, many := work(20), work(2000); many > few+aFew {
		t.Errorf("a commitment of 2,000 keys takes %v allocations, and %v one of 20", many, few)
	}
}
