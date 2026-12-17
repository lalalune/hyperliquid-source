# RE-007 #3916 risk — event handoff and market stop

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 6929fed3f0392f37e80fe72578a968a277ad45b3. Change types: non-ui.

## Reproduce

From the repository root on Linux x86-64 with fresh output directories.
Only independent Rust runs natively. Tool versions, inputs and optimized
probe digest are in results.txt.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/event-handoff
for i in a b; do bash "$q/replay.sh" work/handoff-$i | diff - "$q/results.txt"; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: previously ../queued-events/probe.rs assembled events
inside the fixture and assumed successful visits. Now dispatch_events in
src/node115-oracle-nested-keys/src/dispatch.rs joins dispatch, take, book
selection, builder and append. The visitor can stop both phases before
another pop or reinsertion. The existing infallible dispatch uses the
same traversal.

Runtime logs: results.txt records exact visitor FDEs, hashes, ELF VA
slices, LF transcript digests and two full stop observations. Caller and
builder xrefs are in ../queued-events, full visitor hex in ../filtered-events.
At 0x5a17f3a and 0x5a182fa the unsigned high product shifted 11 selects
the market. The code compares against context+0x7d0 or +0x1340 before
multiplying by 0x510. Rust uses division by 10000. Spot uses context+144.
The replay reads RDX at the compare and follows the checked diagnostic
to the marker 0x156 hook. The row is already gone at that boundary.
The two spot paths proceed even for u64::MAX.

Test results: 36 cases per caller, 1392 event projections and 24 market
stops across four callers. Inputs include 0, 9999, 10000, 39999, 40000,
u64::MAX, filtered snapshot hits or skips and one to three queued copies.
Each comparison includes removed builder inputs, destination, event bytes
[0,136) and [152,192), both remaining maps and heap array order. Changing
jae to ja at both perpetual checks reaches the one-past-end builder hook.
Seven offline Cargo tests passed.

## Limits

Status bytes are synthetic. Allocation, memory primitives, marker drop
and diagnostic endpoints are hooked. Missing is a defensive stop for
invalid state. Neither error return ABI nor panic cleanup is inferred.
No trees, padding, byte identity, registration or gate claim. Next compare
full event storage growth and null allocation after these builder calls.
