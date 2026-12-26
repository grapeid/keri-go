package keri

import (
	"fmt"
	"strings"
	"testing"
)

// A refusal describes the first faults of each kind and counts the others, and
// no kind is missing from it.
func TestARefusalNamesEveryKindOfFaultAndCountsTheRest(t *testing.T) {
	a, e := newRotKey(t, 'a'), newRotKey(t, 'e')
	icp, err := BuildInception(InceptionInput{Keys: pubsOf(a), NextDigests: digestsOf(e)})
	if err != nil {
		t.Fatal(err)
	}
	with := func(fields int) *ValidationError {
		var b strings.Builder
		b.Write(icp[:len(icp)-1])
		for i := 0; i < fields; i++ {
			fmt.Fprintf(&b, `,"x%d":0`, i)
		}
		b.WriteByte('}')
		ve, ok := ValidateEvent([]byte(b.String())).(*ValidationError)
		if !ok {
			t.Fatalf("an event with %d undefined fields was accepted", fields)
		}
		return ve
	}
	count := func(ve *ValidationError, kind FaultKind) (n int) {
		for _, f := range ve.Faults {
			if f.Kind == kind {
				n++
			}
		}
		return n
	}

	if got := with(20); count(got, FaultUndefinedField) != 20 || strings.Contains(got.Error(), "more of this kind") {
		t.Errorf("20 undefined fields are not each described: %v", got)
	}
	many := with(50)
	if count(many, FaultUndefinedField) != 21 || !strings.Contains(many.Error(), "and 30 more of this kind") {
		t.Errorf("50 undefined fields are described %d times: %.300s", count(many, FaultUndefinedField), many)
	}
	// Found after the undefined fields, and still there.
	for _, kind := range []FaultKind{FaultUndefinedField, FaultVersionLength, FaultSAIDMismatch} {
		if !many.Has(kind) {
			t.Errorf("the refusal does not name %s", kind)
		}
	}
}
