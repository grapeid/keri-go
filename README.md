# keri-go

A KERI implementation in Go, built against conformance vectors captured from the
reference implementation, and verified against two independent implementations.

```bash
go get github.com/grapeid/keri-go
```

```go
package main

import (
	"fmt"

	keri "github.com/grapeid/keri-go"
)

func main() {
	// Keys live behind an interface, so a signer backed by a secure enclave —
	// which can never reveal its private key — satisfies it just as well.
	store := keri.NewMemoryKeyStore()
	chain, err := keri.NewKeychain(store, "my-identity", 1)
	if err != nil {
		panic(err)
	}

	keys, _ := chain.CurrentKeys()
	next, _ := chain.NextDigests() // the pre-rotation commitment

	icp, err := keri.BuildInception(keri.InceptionInput{
		Keys:        keys,
		NextDigests: next,
	})
	if err != nil {
		panic(err)
	}

	signed, err := keri.SignEvent(icp, chain.Signers()...)
	if err != nil {
		panic(err)
	}

	// What a peer receives is the event plus its attachments. Verifying it
	// establishes the identity and the keys in force.
	state, err := keri.ValidateSignedKEL([][]byte{signed.Message})
	if err != nil {
		panic(err)
	}
	fmt.Println(state.Identifier)
}
```

## Why it exists

KERI identifiers are self-certifying: an identifier IS a digest of the event
that created it. Change one byte of that event and you have a different
identity. So two implementations either produce byte-for-byte identical output
or they cannot interoperate at all. There is no partial credit.

There was no maintained, permissively licensed KERI implementation that can be
linked into a mobile application. The Python one cannot be linked into a phone;
the Rust one is EUPL-1.2, which a mobile app must statically link and therefore
cannot hold at arm's length. Go links on both desktop and mobile, and this fills
that gap.

## What is implemented

| | |
|---|---|
| Key events | inception, rotation, interaction, delegated inception and rotation |
| Thresholds | integer and fractional-weight, including nested weighted sets, for both current and next keys; `SatisfiesThreshold` answers whether signatures at given places meet one |
| Witnesses | witness lists, thresholds, receipts, receipt streams |
| Validation | key-log validation, signature verification against established key state, delegation authority; one event against the key state it follows (`VerifyEvent`), and an arriving event against a verified log (`Admit`: extends, repeats, or a recovery rotation over interactions, as keripy 1.3.6 decides it) |
| Duplicity | detection of two conflicting events at one sequence number |
| Credentials | ACDC credentials, registries, issuance, revocation, **edge-chain verification** |
| Keys | generation, pre-rotation custody, encrypted-at-rest storage, an interface a hardware signer can satisfy |
| Streams | CESR attachments, and publishing or reading a whole key log |
| Exchange messages | `exn`, built in keripy's exact form (the content `q` and `a` written as keripy writes JSON, the date `dt` in the one form keripy writes), read only in that form, and signed by a non-transferable sender as the couple a keripy `Exchanger` takes (`BuildExchange`, `VerifyExchange`, `SignExchange`, `VerifyExchangeSigned`); vectors built and taken by keripy 1.3.6 in `vectors/keri_exchange_vectors_keripy-1.3.6.json` |
| Signatures | indexed Ed25519 in all four forms keripy defines: `A` and `2A` (a place in the key list and a place in the prior next-key commitments, the same or apart), `B` and `2B` (the key list only) |

Both CESR 1.0 and 2.0 can be read and built. **1.0 is the default**, because 2.0
is not frozen: two builds of the reference produce different 2.0 bytes, and a
self-addressing identifier minted under one form cannot be re-expressed under
the other. See `version.go`.

## What is not implemented

- **Post-quantum signatures.** Ed25519 only.
- **Parts of exchange messages.** Only the form above is built and read, and within it:
  - a message from a transferable sender is refused;
  - a message carrying embedded events is refused: `e` is read only as `{}`;
  - the prior message (`p`) is built and returned as an opaque value, and the chain it names is not followed;
  - neither the recipient (`rp`) nor the prior message (`p`) is checked to be an identifier, as keripy checks neither;
  - `q` and `a` carry only integers: a number with a fraction or an exponent is refused, though keripy takes `1.0`;
  - a signed message carries exactly one attachment group, the sender's couple: a second group is refused, though keripy 1.3.6 takes one.
- **Transaction receipt quadruples** (the `-D` attachment group).
- **OOBI records**, mailboxes, and witness network transport — this is the event
  layer, not an agent.
- **Serialisations other than JSON.** No CBOR, MessagePack, or native CESR.

## How correctness is established

**Conformance.** `vectors/keri_vectors_v1.json` holds what
[keripy](https://github.com/WebOfTrust/keripy) actually produces — the reference
implementation — captured exactly: canonical bytes, identifiers, and cases that
must be refused. The implementation is written until it reproduces them. **71 of
71 cases pass.**

The file is generated, never hand-written. An expectation somebody typed is a
belief about what the answer should be; a captured one is what the reference
actually does, and only the second is worth checking against.

```bash
python3 -m venv .venv && .venv/bin/pip install "keri==1.3.6"
.venv/bin/python3 vectors/generate_vectors.py > vectors/keri_vectors_v1.json
.venv/bin/python3 vectors/verify_vectors.py vectors/keri_vectors_v1.json
go test ./... -run TestConformance -v
```

**Interoperability.** Conformance is a string comparison. The stricter question
is whether other implementations ACCEPT what this one produces, which runs their
validators over our output. Both do:

```bash
# keripy judges what we build
go run ./interop | .venv/bin/python3 interop/verify_interop.py

# keriox — independent Rust — judges the same
go run ./interop | cargo run --manifest-path interop-keriox/Cargo.toml

# the reverse: keripy builds, keri-go must reach keripy's verdict
.venv/bin/python3 interop/keripy_builds.py | go run ./interop/judge
```

The rotation cases are the ones whose authority turns on which keys signed: a
partial rotation with a dual-index signature, an augmented rotation, nested
weighted thresholds for two and three owners, and the cases that must be
refused (too few committed keys signing, a wrong prior-next place, an added
key alone). Each carries keri-go's own verdict, and the keripy judge fails the
run if the two disagree. Both directions exit non-zero on any disagreement.

One difference is deliberate and tested as such: keripy counts a key once per
verified signature and removes only byte-identical ones, so one key signing at
one place in two spellings (A and B, or A and 2A) counts twice and can meet a
two-key signing or prior-next threshold alone. The same holds for a witness
signing as A0 and B0 against a witness threshold of two. keripy also accepts a
key list that names one key twice (`k = [a, a]`, or `n = [H(c), H(c)]`), which
lets that key count at both places. keri-go counts each place and each witness
once and refuses any establishment event that repeats a key or digest. It
refuses the key and digest cases outright, and reports the re-encoded witness
case as not fully witnessed.

`ValidateSignedKEL` reports each event's witness-indexed signatures in
`Witnessing`, counted against the witness list in force for that event, and
`FullyWitnessed` says whether every event meets its witness threshold. The
judge counts a log that is not fully witnessed as refused, as keripy does.

keriox judges 35 of the 45 cases as expected, including witness receipts,
delegation, a credential registry, issuance and revocation, a whole key log
published as a single stream, dual-index signatures and augmented rotations.
The other ten are not put to it: eight carry nested weighted thresholds, which
keriox does not read, and two carry a signature that does not verify, which
keriox refuses outright where keripy and keri-go drop it and judge the rest. That matters more than the keripy result, because keripy
generated the vectors this was built against and keriox had no part in
producing anything here.

## Reading a failure

A case nothing implements yet reports as a **skip**. A case answered *wrongly*
fails loudly with both byte strings.

Those are deliberately different. Unimplemented is progress not yet made; wrong
is a claim that the rest of the world is mistaken. A suite reporting them alike
would hide the second among the first, which is how a quiet divergence survives
to production.

Every case carries a `why` explaining what breaks if an implementation gets it
wrong, and that text prints when the case fails — so a failure says what it
means, not only what differed.

## The rule under everything

**The vector file is the specification, and it is never edited to make a test
pass.** If the code disagrees with a vector, the code is wrong; that assumption
is correct almost every time. If somebody genuinely believes a vector is wrong,
that is a finding to raise, not a line to change — a quietly edited expectation
converts a disagreement with the whole KERI ecosystem into one nobody can see.

## Other documents

- `MEASUREMENTS.md` — what this package costs in binary size and parsing time,
  measured against the Rust implementation it replaces.
- `MOBILE.md` — building and binding for iOS and Android, and what is not yet
  proven there.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.

Copyright 2026 Rob Andersen.
