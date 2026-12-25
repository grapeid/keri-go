package keri

import (
	"reflect"
	"testing"
)

// Groups inside groups are read in the order they are written, as the same
// groups are with nothing around them, and one unreadable group at any depth
// refuses them all.
func TestNestedAttachmentGroupsAreReadInOrder(t *testing.T) {
	log, _ := aWitnessedLog(t)
	raw, attached, err := splitStream(log[0])
	if err != nil {
		t.Fatal(err)
	}
	inside := func(s string) string {
		n := len(s) / 4
		return "-V" + string([]byte{b64Alphabet[n/64], b64Alphabet[n%64]}) + s
	}
	a, b := string(attached[:92]), string(attached[92:])
	plain, err := parseAttachments([]byte(a + b + a + b))
	if err != nil || len(plain) != 6 {
		t.Fatalf("%d groups read (%v), want 6", len(plain), err)
	}
	order := ""
	for _, g := range plain {
		order += g.Counter
	}
	if order != "-A-B-B-A-B-B" {
		t.Fatalf("the groups are read in the order %s", order)
	}
	for _, s := range []string{
		inside(a + b + a + b),
		a + inside(b+inside(a)) + b,
		inside(inside(a)+b) + inside("") + a + inside(inside(inside(b))),
	} {
		got, err := parseAttachments([]byte(s))
		if err != nil || !reflect.DeepEqual(got, plain) {
			t.Errorf("read as %d groups (%v), want the same 6", len(got), err)
		}
		if _, err := ValidateSignedKEL([][]byte{append(raw[:len(raw):len(raw)], s...)}); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []string{a + inside(b+"-ZAA"), a + inside(inside(a)+"-VAB")} {
		if got, err := parseAttachments([]byte(s)); err == nil || got != nil {
			t.Errorf("an unreadable group inside another leaves %d groups and the error %v", len(got), err)
		}
	}
}
