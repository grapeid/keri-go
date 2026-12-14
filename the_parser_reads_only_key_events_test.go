package keri

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ParseEvent reads only KERI messages: the version string as the first field
// at its fixed offset, naming the KERI protocol, and a message type KERI
// defines. JSON that is not one is refused, even where it uses an event's
// field names.
func TestTheParserRefusesJSONThatIsNotAKeyEvent(t *testing.T) {
	for name, raw := range map[string]string{
		"a sign-in assertion": `{"v":"IALOGIN10JSON","t":"login-assertion","d":"EF9qR6iOOoLsEfX7YTtKyX2qOCSU86WozIlOqVtLGGDN",` +
			`"i":"EHLY4ot_n1md6Naiq7DYSMDELaTJ8VvACMHVNXKTj_pu","s":"0","nonce":"n"}`,
		"an arbitrary JSON object":                             `{"t":"icp","d":"E","i":"E","s":"0","k":["D"],"n":["E"]}`,
		"an empty object":                                      `{}`,
		"a version string that is not the first field":         `{"t":"icp","v":"KERI10JSON000000_","d":"E","i":"E","s":"0"}`,
		"a version string deeper in the bytes":                 `{"note":"x","v":"KERI10JSON000000_","t":"icp","d":"E","i":"E","s":"0"}`,
		"a first field that only begins with a version string": `{"v":"KERI10JSON000000_extra","t":"icp","d":"E","i":"E","s":"0"}`,
		"a version string of another protocol":                 `{"v":"ACDC10JSON000000_","t":"iss","d":"E","i":"E","s":"0"}`,
		"an unknown message type":                              `{"v":"KERI10JSON000000_","t":"login-assertion","d":"E","i":"E","s":"0"}`,
		"no message type":                                      `{"v":"KERI10JSON000000_","d":"E","i":"E","s":"0"}`,
	} {
		if ev, err := ParseEvent([]byte(raw)); err == nil {
			t.Errorf("%s was read as a %q event", name, ev.Ilk)
		}
	}
}

// Every event in the vectors keripy produced in a form this package reads
// still parses: KERI 1.0, and 2.0 as keripy 1.3.6 writes it. keripy
// 2.0.0-dev6's longer version string is not among them (see the next test).
func TestTheParserStillReadsEveryEventKeripyWrote(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("vectors", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors found: %v", err)
	}
	read := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc interface{}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, raw := range keriEventsIn(doc) {
			if _, err := ParseEvent(raw); err != nil {
				t.Errorf("%s: an event keripy wrote is refused: %v\n%s", f, err, raw)
			}
			read++
		}
	}
	t.Logf("%d events keripy wrote were read", read)
	if read == 0 {
		t.Fatal("no KERI events were found in the vectors, so nothing was checked")
	}
}

// keriEventsIn is every string in doc that is, or base64-decodes to, bytes
// beginning with a KERI version string as their first field.
func keriEventsIn(doc interface{}) [][]byte {
	var out [][]byte
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			for _, e := range x {
				walk(e)
			}
		case []interface{}:
			for _, e := range x {
				walk(e)
			}
		case string:
			candidates := []string{x}
			if d, err := base64.StdEncoding.DecodeString(x); err == nil {
				candidates = append(candidates, string(d))
			}
			for _, c := range candidates {
				if strings.HasPrefix(c, `{"v":"KERI`) && versionPattern.FindStringIndex(c) != nil {
					if end := strings.LastIndex(c, "}"); end == len(c)-1 {
						out = append(out, []byte(c))
					}
				}
			}
		}
	}
	walk(doc)
	return out
}

// keripy 2.0.0-dev6 writes a 19-character version string, which this package
// does not read (DefaultVersion says so, and ValidateEvent already refuses such
// an event). ParseEvent refuses it too, on purpose, until the form is supported.
func TestTheParserRefusesTheDev6VersionString(t *testing.T) {
	raw := `{"v":"KERICAACAAJSONAAEt.","t":"icp","d":"E","i":"E","s":"0","kt":"1","k":["D"],"nt":"1","n":["E"],"bt":"0","b":[],"c":[],"a":[]}`
	if ev, err := ParseEvent([]byte(raw)); err == nil {
		t.Errorf("a keripy 2.0.0-dev6 event was read as a %q event", ev.Ilk)
	}
}
