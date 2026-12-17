# RE-005 #3907 — node #115 fixed triple prefix

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `28fec5fc4fa3db95c0c5cdac9c0c523482d140f4` plus this change.
Independent MIT Rust in `src/node115-bulk-record-decoder/src/triple.rs`.

## Scope

The crate's existing library, stdin probe and two integration test units
only expose one record. The real path dependency node115-u64-reader-state
retains the cursor and logical count. The library projects marker diagnostics
and reads the fixed tail. The separate net-utils GreetingHash arm already
performs three reads through bincode-fork. The earlier
RE-005-node115-serialization-box-record3-decode compiler experiment used
a stand-in record body. This packet exercises the actual composed reads,
including partial state on errors beyond record one, through a new
`decode_triple_prefix` API. It uses alloc for the successful box.

An initial library export failed make verify because RE-005-bulk-record-decoder-115 pins src/lib.rs by SHA-256. The original file was restored. The standalone module is included by path from the probe and Cargo integration test. It is not exported by the pinned library.

## Observations

The verifier decodes six .eh_frame PC-relative range fields and partitions
their .text with Capstone. See offline.log for the complete triple caller
and copy helper, selected xrefs, relocations and four caller CFG traces.
Variant 2 at 0x582b565 falls through to the call at 0x582b576.
The caller saves RSI in R15 and restores that same reader for the second
and third calls to 0x5968840. No count read or array charge intervenes.
Each dword tag 1 converges on 0x4e05cfa with the 32-byte error.
Success copies 0x810-byte records into stack slots +820, +1030, +1840
(hex), then copies 0x1830 bytes to allocated storage and writes tag 0x12.
The adjacent 0x5968980 starts another FDE outside the record path.

0x5968872 and 0x596888a call 0x5821340 before 0x59688a2 calls
0x58214b0. In limited mode the two adds of 8 and one of 2048 each
store before the limit branch. Overflow bypasses the store. On short
input the blob reports the deficit without advancing. For marker ff,
the slow path through slot 0x64e7f80 stores the advanced cursor before
classification. Above eight remaining bytes the fast path reaches
0x582140d before cursor stores. Both supply 5 and 12.

## Interpretation and limits

The inferred safe result is a boxed ordered triple or the first error,
with the exact unread suffix and charge. The oracle uses the observed call
sequence and immediate operands to compute nine cumulative cut points
for one-byte scalar fixtures. It checks 6,151 prefix lengths, 6,193
budgets, 6,193 counter headrooms, one unlimited case and 12 corruptions
(ff at all six scalar offsets with 8 and 9 bytes left). Probe rows are
consumed length, charge, outcome and active error fields. Success also
checks every payload byte, field order and trailer retention.

This is a static projection with calls assumed to return and successful
allocation. It does not emulate the binary, test allocator failure, match
ABI or establish compiler identity. Mixed 3- and 9-byte fields are covered
by tests/triple.rs including refusal versus shortfall on the third blob. No new registerable windows or gate changes.
The existing triple window is node115-fp-i3907-ser-decode-box-arr3-struct2064-4e05c10.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, nine crate tests and 18,550 matching probe rows.

Proof of change: run from repository root with the commands below.

Runtime logs: [offline.log](offline.log) contains the static evidence and sampled output with a SHA-256 over all probe rows.

```sh
p=research/work-items/RE-005-node115-part-serialization-04-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-bulk-record-decoder/Cargo.toml
rustfmt +1.95.0 --check --edition 2024 src/node115-bulk-record-decoder/src/triple.rs "$p/probe.rs"
python3 "$p/verify.py" >work/replay04
cmp "$p/offline.log" work/replay04
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
