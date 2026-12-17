# RE-007 #3916 risk — base lookup through spot event append

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 4c233fa9f780965319ce5e0194d77bc15664aa20. Change types: non-ui.

## Reproduce

Run on Linux x86-64 from the repository root with fresh output directories.
Versions, exact inputs and optimized probe digest are in results.txt.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/spot-dispatch
for i in a b; do bash "$q/replay.sh" work/spot-dispatch-$i | diff - "$q/results.txt"; done
for p in spot-status event-growth; do bash "$q/../$p/replay.sh" work/spot-regression-$p; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Proof of change: ../spot-status supplied a side at slot 0x64e5a60 and
../event-growth supplied opaque statuses. Both spot visitors now follow
the actual builders, lookup and growth in one static trace. Independent
Rust in src/node115-oracle-nested-keys/src/spot.rs joins try_dispatch,
take and build to typed events through dispatch.rs and event_vec.rs.
Only reconstructed Rust executes natively.

Runtime logs: results.txt records decoded path inputs, FDE hashes and the
complete lookup at ELF VA [0x3c087b0,0x3c08902). See ../spot-status for
the four rel32 calls in visitors 0x5a18550 and 0x5a18840 and both builder
bodies. The first map's singleton +8 key selects +16 series. The second
singleton checks +152 against that series, then compares +24 before +56
against the original base. The first side wins a tie. A first miss gives
tag 2. A missing series or unmatched sides gives tag 3 with word 4 or 2.
The builders ignore that word in both cases. Series and side names are
inferred. Rust intentionally projects both fallback tags to None.

## Implementation and comparison

Test results: two identical optimized transcripts. All 126 comparisons
include active status fields, symbol, event envelope, allocation requests,
remaining rows and pending heap. There were 32 successes, 72 pair stops
(including filtered overrides after earlier appends), eight token and
eight decimal stops, and six null allocations. Three altered lookup
displacements diverged. An initial +24 to +16 control was insensitive
with zero-filled spare bytes. Distinct fill and equal sides now expose
the priority change from #250 to #251. Both prior replays passed on the
new sources with unchanged differential counts and hashes. Seven Cargo
tests and make verify catalogue-check passed.

The last JSON line records the complete optimized lookup and target.
272 versus 338 bytes, no mask or aligned credit. Rust uses logical
BTreeMaps and omits the diagnostic word. No registration or gate.
The emulator retains earlier allocator, formatter and panic hooks,
moving temporary strings to distinct fixture storage. No unwind, physical
map equivalence or multi-entry trace claimed. Next follow the two
multi-entry probes at 0x3ed2180 and 0x3ed2280 after 0x47172c0.
