package keri

import (
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"testing"
)

// The measure for belowOne: weights added one after the other as big.Rat, in
// lowest terms at every step.

func ratOf(w weight) *big.Rat {
	return new(big.Rat).SetFrac(new(big.Int).SetUint64(w.num), new(big.Int).SetUint64(w.den))
}

func ratSum(ws []weight) *big.Rat {
	sum := new(big.Rat)
	for _, w := range ws {
		sum.Add(sum, ratOf(w))
	}
	return sum
}

var ratOne = big.NewRat(1, 1)

// ratReachable is what reachable says, by that measure.
func ratReachable(t *parsedThreshold) string {
	for i, c := range t.clauses {
		top := new(big.Rat)
		for _, e := range c {
			if e.set != nil {
				if sum := ratSum(e.set); sum.Cmp(ratOne) < 0 {
					return fmt.Sprintf("the weighted set %s in clause %d sums to %s, which never "+
						"reaches 1", ratOf(e.weight).RatString(), i, sum.RatString())
				}
			}
			top.Add(top, ratOf(e.weight))
		}
		if top.Cmp(ratOne) < 0 {
			return fmt.Sprintf("the weights in clause %d sum to %s, which never reaches 1, so "+
				"no set of signatures could ever satisfy it", i, top.RatString())
		}
	}
	return ""
}

// ratSatisfied is what satisfiedBy answers, by that measure.
func ratSatisfied(t *parsedThreshold, at map[int]bool) bool {
	size := t.slots()
	for p := range at {
		if p < 0 || p >= size {
			return false
		}
	}
	offset := 0
	for _, c := range t.clauses {
		clause := new(big.Rat)
		for _, e := range c {
			if e.set == nil {
				if at[offset] {
					clause.Add(clause, ratOf(e.weight))
				}
				offset++
				continue
			}
			inner := new(big.Rat)
			for _, w := range e.set {
				if at[offset] {
					inner.Add(inner, ratOf(w))
				}
				offset++
			}
			if inner.Cmp(ratOne) >= 0 {
				clause.Add(clause, ratOf(e.weight))
			}
		}
		if clause.Cmp(ratOne) < 0 {
			return false
		}
	}
	return len(at) > 0
}

// someWeights is weights of one kind: small, with large denominators, a sum of
// exactly one, or a sum one part in a large number away from it.
func someWeights(r *rand.Rand) []string {
	n := 1 + r.Intn(7)
	var out []string
	switch r.Intn(5) {
	case 0: // small, whole numbers, zeros and unreduced ones among them
		for i := 0; i < n; i++ {
			d := 1 + r.Intn(9)
			out = append(out, fmt.Sprintf("%d/%d", r.Intn(d+1), d))
		}
		if r.Intn(4) == 0 {
			out = append(out, []string{"0", "1"}[r.Intn(2)])
		}
	case 1: // large denominators
		for i := 0; i < n; i++ {
			d := r.Uint64()>>uint(r.Intn(60)) | 1
			out = append(out, fmt.Sprintf("%d/%d", d/uint64(1+r.Intn(n+1)), d))
		}
	case 2: // the largest number a weight may hold
		for i := 0; i < n; i++ {
			d := ^uint64(0) - uint64(r.Intn(3))
			out = append(out, fmt.Sprintf("%d/%d", d-uint64(r.Intn(2)), d))
		}
	case 3: // one cut into parts: exactly one, now and then a little less or more
		d := r.Uint64()>>uint(r.Intn(50)) | 1<<8
		left := d
		for i := 0; i < n; i++ {
			part := r.Uint64() % (left/2 + 1)
			out = append(out, fmt.Sprintf("%d/%d", part, d))
			left -= part
		}
		out = append(out, fmt.Sprintf("%d/%d", max(left, 1)-uint64(r.Intn(2)), d))
	default: // 1/2+1/6+1/12+... + 1/n is exactly one, over denominators that differ
		n += 1 + r.Intn(40)
		scale := uint64(1 + r.Intn(1<<30))
		for i := 2; i <= n; i++ {
			d := uint64(i) * uint64(i-1)
			out = append(out, fmt.Sprintf("%d/%d", scale, d*scale))
		}
		last := uint64(n) * scale * 1_000_003
		out = append(out, fmt.Sprintf("%d/%d", scale*1_000_003-uint64(r.Intn(2)), last))
	}
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// someThreshold is one clause or several, of weights and of weighted sets.
func someThreshold(r *rand.Rand) string {
	var clauses []string
	for c := 1 + r.Intn(3); c > 0; c-- {
		var elems []string
		for _, w := range someWeights(r) {
			e := `"` + w + `"`
			if r.Intn(3) == 0 {
				set, _ := json.Marshal(someWeights(r))
				e = "{" + e + ":" + string(set) + "}"
			}
			elems = append(elems, e)
		}
		clauses = append(clauses, "["+strings.Join(elems, ",")+"]")
	}
	if len(clauses) == 1 {
		return clauses[0]
	}
	return "[" + strings.Join(clauses, ",") + "]"
}

// Every verdict on a threshold is the one its exact sum gives, and so is every
// message whose sum is short.
func TestAThresholdIsJudgedByItsExactSum(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	seen := map[string]int{}
	exactlyOne := 0
	for i := 0; i < 20_000; i++ {
		text := someThreshold(r)
		th, err := parseThreshold([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		for _, c := range th.clauses {
			var top []weight
			for _, e := range c {
				top = append(top, e.weight)
			}
			sum := ratSum(top)
			if sum.Cmp(ratOne) == 0 {
				exactlyOne++
			}
			if got := belowOne(top) == nil; got != (sum.Cmp(ratOne) >= 0) {
				t.Fatalf("%v sums to %s, and reaches one is %v", top, sum.RatString(), got)
			}
		}

		want, got := ratReachable(th), ""
		if err := th.reachable(); err != nil {
			got = err.Error()
		}
		if (want == "") != (got == "") {
			t.Fatalf("%s: got %q, want %q", text, got, want)
		}
		if got != want && !strings.Contains(got, "less than 1") {
			t.Fatalf("%s: the message is %q, want %q", text, got, want)
		}
		seen[fmt.Sprintf("reachable %v", want == "")]++

		for k := 0; k < 3; k++ {
			at := map[int]bool{}
			leaveOut := r.Intn(4)
			for p, size := 0, th.slots(); p < size; p++ {
				if leaveOut == 0 || r.Intn(4*leaveOut) != 0 {
					at[p] = true
				}
			}
			if r.Intn(50) == 0 {
				at[th.slots()] = true
			}
			want := ratSatisfied(th, at)
			if got := th.satisfiedBy(at); got != want {
				t.Fatalf("%s at %v: got %v, want %v", text, at, got, want)
			}
			seen[fmt.Sprintf("satisfied %v", want)]++
		}
	}
	// Each answer was asked for often enough to mean something.
	for _, k := range []string{"reachable true", "reachable false", "satisfied true", "satisfied false"} {
		if seen[k] < 2_000 {
			t.Errorf("%s came up only %d times", k, seen[k])
		}
	}
	if exactlyOne < 2_000 {
		t.Errorf("a clause of exactly one came up only %d times", exactlyOne)
	}
	t.Logf("%v, clauses of exactly one: %d", seen, exactlyOne)
}

// A threshold's weights are written in lowest terms.
func TestAWeightIsWrittenInLowestTerms(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "0/7": "0", "1": "1", "5/5": "1", "2/4": "1/2", "010/030": "1/3",
		"18446744073709551614/18446744073709551615": "18446744073709551614/18446744073709551615",
	} {
		w, err := parseWeight(in)
		if err != nil || w.String() != want || w.String() != ratOf(w).RatString() {
			t.Errorf("%s is written %s (%v), want %s", in, w, err, want)
		}
	}
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 5_000; i++ {
		for _, in := range someWeights(r) {
			want, _ := new(big.Rat).SetString(in)
			if w, err := parseWeight(in); err != nil || w.String() != want.RatString() {
				t.Fatalf("%s is written %s (%v), want %s", in, w, err, want.RatString())
			}
		}
	}
}

// A refusal gives the sum where it is short, and leaves it out where it is long.
func TestARefusedThresholdNamesAShortSumOnly(t *testing.T) {
	refusal := func(th string) string {
		_, err := SatisfiesThreshold(json.RawMessage(th), []int{0})
		if err == nil {
			t.Fatalf("%.80s was answered rather than refused", th)
		}
		return err.Error()
	}
	for th, sum := range map[string]string{
		`["1/2","1/4"]`:               "clause 0 sum to 3/4,",
		`["0"]`:                       "clause 0 sum to 0,",
		`[["1"],["1/3","1/6"]]`:       "clause 1 sum to 1/2,",
		`["1",{"1/2":["1/3","2/6"]}]`: "the weighted set 1/2 in clause 0 sums to 2/3,",
	} {
		if got := refusal(th); !strings.Contains(got, sum) {
			t.Errorf("%s: %q does not say %q", th, got, sum)
		}
	}
	long := `["1/18446744073709551557","1/18446744073709551533","1/18446744073709551521",
		"1/18446744073709551437"]`
	if got := refusal(long); !strings.Contains(got, "clause 0 sum to less than 1,") {
		t.Errorf("a sum of over a hundred digits is not left out: %q", got)
	}
}
