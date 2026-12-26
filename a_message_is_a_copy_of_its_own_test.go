package keri

import (
	"bytes"
	"testing"
)

// A caller may write to a message ParseKELStream returned, or append to it,
// without changing another message or the stream.
func TestAMessageOfAStreamIsACopyOfItsOwn(t *testing.T) {
	log, _ := aWitnessedLog(t)
	stream, err := ExportKEL(log)
	if err != nil {
		t.Fatal(err)
	}
	was := bytes.Clone(stream)
	for i := range log {
		got, err := ParseKELStream(stream)
		if err != nil {
			t.Fatal(err)
		}
		_ = append(got[i], bytes.Repeat([]byte{'x'}, 200)...)
		for at := range got[i] {
			got[i][at] = 'x'
		}
		for j := range log {
			if j != i && !bytes.Equal(got[j], log[j]) {
				t.Errorf("writing to message %d changed message %d", i, j)
			}
		}
		if !bytes.Equal(stream, was) {
			t.Fatalf("writing to message %d changed the stream", i)
		}
	}
}

// Whitespace before a message is no part of it, and after an attachment it is
// refused.
func TestSpaceBeforeAMessageIsLeftOut(t *testing.T) {
	log, _ := aWitnessedLog(t)
	for _, m := range log {
		got, err := ParseKELStream(append([]byte("\n\t "), m...))
		if err != nil || len(got) != 1 || !bytes.Equal(got[0], m) {
			t.Fatalf("a message after whitespace is read as %q (%v)", got, err)
		}
		if _, err := ParseKELStream(append(bytes.Clone(m), '\n')); err == nil {
			t.Fatal("whitespace after an attachment was taken")
		}
	}
}
