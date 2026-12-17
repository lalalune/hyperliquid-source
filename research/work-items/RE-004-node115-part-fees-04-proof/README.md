# RE-004 #3913 / fees / part-fees-04

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Development baseline e536c4575892d4577e5e725200d238b9cbed7f6d plus
the build inputs hashed in tests.txt. Boat can advance main between checks.

## Question and result

Can a primary fill credit stop after updating its payer? The earlier
RE-004-fee-active-scaling-rust-115/fill-dispatch packet ends at the call.
Its primary-frontiers sibling starts with scaled inputs and assumes returning
lookups and diagnostics. The free Rust apply_primary similarly scales by 100
and projects four already resolved words. FillCall::apply_primary now consumes
the unscaled fill_distribution result and resolves cells in order. No crate
dependencies added. lib.rs uses core and alloc, the original input_only_driver
and sealed corpus cover the scaler, and adversarial_115 covers cleanup and
fill amount selection. The new std example only supplies inputs and prints
observations.

## Observations

offline.txt records disassembly, direct xrefs, body hashes and edges. The
verifier reads the three indexed .eh_frame records, checks CIE PC-relative
sdata4 encoding and decodes the exact extents. In 0x3c10000 the loads at
0x3c1095f/966 and 0x3c10aa0 feed stack +128/+130/+138 (hex), relative to
RCX +60/+68/+70 at 0x3c10bc9. The call targets 0x3c1ae50. R15 saves RCX.
Both user paths call 0x4717440. Entry RDX is saved via RBX at stack +8
and reused at 0x3c1b0c1 for the second 0x3cd7aa0 call. Both paths resolve
via 0x3f14bc0, whose flat return uses index times 48 and ring return uses
index times 56 plus 8. Six words model the value extent only.

The +28 update precedes the tag check. Tag 1 selects two checked subtractions
and stores at +20 then +18 before the second user path at 0x3c1afe2,
even for amount zero. After 0x3c1b103 the returned pointer supplies +8.
For gross 7, rebate 2, protocol 3 and amount 1, stopping at that lookup
leaves paid/net/protocol at 12/15/20 from 11/13/17. A first lookup stop
leaves all three unchanged. Arithmetic stops precede the affected store.

## Evidence

Change types: non-ui

Test results: Linux AMD64 rustc 1.95.0. Run from repository root.

```sh
p=research/work-items/RE-004-node115-part-fees-04-proof
s=src/node115-fee-active-scaling
make doctor
make verify
python3 "$p/verify.py" >work/fees04-replay.txt
cmp "$p/offline.txt" work/fees04-replay.txt
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/fees04-target
python3 tests/test_fee_active_scaling115.py
rustfmt +1.95.0 --edition 2021 --check "$s/settlement.rs" "$s/examples/primary_trace.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 2,016 stimuli per debug/release profile, zero differences
across event order, completion and twelve words. Three kinds, seven amount
tuples, six initial states, two destinations, eight stop indices (zero
disables stopping). Includes same-cell, zero, double borrow and u64 limits.
Changing the decoded 0x3c1afde store displacement in memory from 0x18 to
0x20 breaks 688 comparisons. No binary changes or normalization.

Runtime logs: offline.txt and tests.txt. Four Cargo and seven Python tests
passed. Changed Rust files pass rustfmt. Crate-wide fmt check also reported
pre-existing differences in tests/adversarial_115.rs, left untouched.

## Inferences and limits

Names and key semantics are inferred. Replay starts with synthetic arguments
and a modeled payer resolution at 0x3c1af3f, follows 79 decoded instructions
including six diagnostic sites, abstracts the second user lookup through
0x3c1b108 and ends at 0x3c1af5c or 0x3c1b121. The caller packing and
lookup arguments are static observations, outside the arithmetic interpreter.
Diagnostic continuations assume normal return without ledger mutation.
Stops are observations, not native error results. The sole observed direction
at 0x3c1b080 adds zero after a borrow. No map insertion, secondary processing,
unwind, native execution, binary identity or gate claim. Neither caller nor
distributor is a registerable compiler match here. 0x3f14bc0 already has
a foundation window. Full suite and catalogue integration remain with review.

## Build constraint

An initial direct lib.rs edit failed make verify with a packet digest
mismatch. The earlier scaling manifest pins that exact file and standalone
rustc replays compile it directly. Restored its original bytes. Cargo now
uses settlement.rs as the no_std root, re-exporting the unchanged module
and adding the fill method. Its nested no_std attribute is redundant there.
The new API is available through Cargo, absent from standalone lib.rs builds.
