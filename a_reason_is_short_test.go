package keri

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// A reason is kept as it is up to 1,000 bytes, and cut between two characters
// where it is longer.
func TestAReasonIsCutBetweenTwoCharacters(t *testing.T) {
	for _, kept := range []string{"", "short", strings.Repeat("a", 1000), strings.Repeat("é", 500)} {
		if got := ShortReason(kept); got != kept {
			t.Errorf("a reason of %d bytes is changed to %d", len(kept), len(got))
		}
	}
	for char, whole := range map[string]int{"a": 1000, "é": 1000, "ⅷ": 999, "🔑": 1000} {
		for before := 0; before < len(char); before++ {
			long := strings.Repeat("a", before) + strings.Repeat(char, 1200)
			got := ShortReason(long)
			cut, signed := strings.CutSuffix(got, "…")
			if !signed || !utf8.ValidString(got) || !strings.HasPrefix(long, cut) ||
				len(cut) > 1000 || len(cut) <= 1000-len(char) {
				t.Errorf("%d bytes and then %q are cut to %d bytes, signed %v", before, char, len(cut), signed)
			}
			if before == 0 && len(cut) != whole {
				t.Errorf("%q is cut to %d bytes, want %d", char, len(cut), whole)
			}
			if again := ShortReason(got); again != got {
				t.Errorf("a cut reason is cut again")
			}
		}
	}
}

// Whatever an event holds, each fault found in it is described shortly, and so
// is the reason it cannot be read for.
func TestEachFaultIsDescribedShortly(t *testing.T) {
	h := newHistory(t)
	icp := h.messages[0][:mustEventLength(t, h.messages[0])]
	long := strings.Repeat("ⅷ", 700)
	put := func(field, value string) []byte {
		t.Helper()
		fields, err := scanFields(icp)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fields {
			if f.Name == field {
				return []byte(string(icp[:f.ValueStart]) + value + string(icp[f.ValueEnd:]))
			}
		}
		t.Fatalf("the inception has no %s", field)
		return nil
	}
	short := func(where, text string) {
		t.Helper()
		if len(text) > 1000+len("…") || !utf8.ValidString(text) {
			t.Errorf("%s: a reason of %d bytes, valid text %v", where, len(text), utf8.ValidString(text))
		}
	}
	cut := 0
	for _, field := range []string{"i", "d", "s", "t", "bt", "kt", "k", "n", "b"} {
		value := `"` + long + `"`
		if field == "k" || field == "n" || field == "b" {
			value = "[" + value + "," + value + "]"
		}
		ve, ok := ValidateEvent(put(field, value)).(*ValidationError)
		if !ok {
			t.Fatalf("%s: accepted", field)
		}
		for _, f := range ve.Faults {
			short(field, f.Detail)
			if strings.HasSuffix(f.Detail, "…") {
				cut++
			}
		}
		if _, err := ParseEvent(put(field, value)); err != nil {
			short(field+" unread", err.Error())
		}
	}
	if cut == 0 {
		t.Error("no reason was long, so nothing was tried")
	}
	_, err := SatisfiesThreshold(json.RawMessage(`["`+long+`"]`), []int{0})
	if err == nil {
		t.Fatal("a threshold of no weight was read")
	}
	short("a threshold", err.Error())
}
