# RE-007 #3916 risk — perpetual queue through typed event append

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 9e969ac20cbab58b5eb89b0c2060b0d2a41bca87.

## Reproduce

Linux x86-64 project root, fresh work paths, tool versions and input
hashes in results.txt. Only independent Rust executes natively.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/perp-dispatch
for i in a b; do bash "$q/replay.sh" work/perp-dispatch-$i | diff - "$q/results.txt"; done
for p in perp-status event-handoff event-growth; do bash "$q/../$p/replay.sh" work/regression-$p; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui

Proof of change: the infallible builder in ../event-handoff could only
supply a synthetic status. src/node115-oracle-nested-keys/src/perpetual.rs
now connects both phases of try_dispatch to take, removed-row selection,
Market::build and fallible event append. The test uses Venue::append_event
with the actual requested allocation sizes.

Runtime logs: results.txt retains ELF VA ranges and hashes, whole visitor
bytes, representative results and transcript digest. The two 0x640-spaced
dispatch variants at 0x5a164d0 and 0x5a17150 enter visitors 0x5a17dd0
and 0x5a18190. They select a 0x510-byte descriptor through context
+0x7c8 or +0x1338. All four rel32 sites documented in ../perp-status
are visited with both builder bodies interpreted. Growth uses 0x59630a0.
A pending live hit can remove a filtered payload selecting 39999,
even when wanted is 10000. This can stop on local asset 9999 in market
three after an earlier live append.

Test results: two identical optimized transcripts over 166 cases. Each
compares the active status and event fields, allocation sequence, maps
and pending heap order. 38 runs appended twelve events each. Of 86
asset stops, 38 preserved one event. Four decimal and 32 market stops
preserved none. Six failed allocations preserved zero, four or eight.
Moving the +80 load to +88 independently at 0x5182bce and 0x5181e14
caused asset stops with one and zero events respectively. Eight Cargo
tests and the three earlier differential replays passed.

## Limits

Static projection with allocator, memory primitive, diagnostic and
marker hooks. No panic cleanup, symbol allocation failure, physical tree
or inactive payload claim. No compiler placement comparison for this
generic callback path, no mask, registration or gate requested. Next
resolve the name allocation failure before event growth and the caller's
cleanup obligations on a failed build.
