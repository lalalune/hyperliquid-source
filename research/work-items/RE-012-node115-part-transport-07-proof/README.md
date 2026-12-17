# RE-012 #3911 transport — grouped LZ4 extension writes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Reference checkout dbfef03b4128120ac8ef111e7b7d9f4e9839f319. All coordinates are ELF virtual
addresses. Does the scalar emitter preserve the grouped loops' final
state even when capacity expires at a group boundary?

## Observations

The earlier RE-012-lz4-match-sequence-115 packet derived the grouping rule
but implemented a scalar reduction. Its frozen cases compare the final
state. In src/node115-lz4-match-sequence, src/lib.rs uses core only.
src/probe.rs uses std for the TSV adapter and calls the real library.
tests/contract.rs and tests/node115.rs check final stage outcomes. There
are no external Cargo dependencies. No prior test observes this transition.

verify.py reads the signed PC-relative start and range from each .eh_frame
record using the shared zR CIE, then partitions both bodies with Capstone
x86-64 Intel syntax. offline.txt records the two calls to 0x477e5c0 and
selected raw instructions. The verifier checks every non-padding instruction
from each excess entry up to the scalar loop, including bypasses and backedges.

| Entry | DWORD loop | Used store | Scalar guard |
|---|---|---|---|
|477ec65|477ecd0|477ece1|477ecf0|
|477ed8c|477ee00|477ee12|477ee20|
|477f373|477f3e0|477f3f1|477f400|
|477f49c|477f510|477f522|477f530|

Literal paths compute R8 + ~R13 after the token, match paths compute
R8 - RDI - 2 after the offset. Both clamp the high product shifted by
seven to this available space. Each backedge precedes the +0x10 length
store. The four-byte loop has no intervening length store.

## Interpretation and change

For excess E >= 255, multiplying E-255 by 0x8080808080808081 and shifting
right 71 gives floor(E/255)-1. The multiplier times 255 equals 2^71+127,
and 127 times any u64 is below 2^71, too small to cross a quotient boundary.
For the clamped limit L, incrementing and subtracting the low two bits
(or four when zero) rounds L down to a multiple of four. The new tests/grouped.rs reconstruction
grouped_prefix writes that many bytes and updates used once for a nonempty
grouped prefix. For E=1020 and four free bytes the scalar loop owns all
four bytes. At E=1275 the grouped loop owns four and the scalar loop
immediately encounters the capacity guard. The production library remains scalar. An initial production edit failed
make verify because RE-012-lz4-match-sequence-115 pins src/lib.rs and
README.md. Both files were restored before validating this test-only model.
The new comparison uses 3,564 cuts across literal and match paths, including
exactly enough room for the terminator. It checks the actual emit result,
cursor and complete buffer against the reconstructed grouped and scalar
tail writes. This independently tests the prior reduction at both exits.

## Evidence

Change types: non-ui

Test results: From the root on Boat Linux AMD64 run

```sh
make doctor
make verify
p=research/work-items/RE-012-node115-part-transport-07-proof
python3 "$p/verify.py" > work/t7-replay.txt
diff -u "$p/offline.txt" work/t7-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier runs cargo +1.95.0 test --locked --offline
-j2 with the component manifest and temporary work target in debug and
release. Each profile passes six tests including 3,400 intermediate cases
against the native multiply/shift and conditional-move arithmetic. Both
profiles retain all 38,856 prior frozen full-sink results. An in-memory
threshold edit from four to five fails the static check below the digest
guard. A compiled model mutant dropping the reserved FF fails the new test.

Runtime logs: offline.txt contains the offline comparison and controls.
Only independent Rust ran. The capture was read statically.

The two compressor windows already appear under node115-ovf-vendor in
byte-coverage.json. Zero new registration candidates. No masks, compiler
identity, panic ABI, runtime fault visibility, performance or gate claims.
Optimizers may merge Rust stores. Next compare optimized store ordering
in the context of the caller and its sink representation.
