# RE-009 #3923 ABCI retained history across successive cuts

Change types: non-ui

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d1f7da6750640af51317ff5540acf7a70350d966. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs and tests/apply_block_emulation_115.rs
in that crate, unchanged lock and dependencies. Synthetic rows only.

## Evidence

target.log extends the adjacent leaf-occupancy static trace. Both ELF
apply FDEs call the same raw and digest splits at 0x5a0584e/0x5a05ee3
and 0x5a0707c/0x5a076f8. Each also calls the prefix drain twice in its
code, once for each history. The wrappers call 0x4ca3ca0 as checked
in the adjacent packet. The log includes bytes for the retained border
from 0x4ca4100 through root collapse and return register setup.

At 0x4ca4100 the first two edges are +0x1c8 and +0x1d0. Their u16
counts at +0x1c2 plus one separator are compared to 12. Below that
threshold 0x4ca4159 calls merge. Otherwise the first count above five
skips rotation. For zero through five, 0x4ca4185..0x4ca419a writes
six and subtracts the deficit from the second node, exchanging the
separator at +0x168. 0x4ca449b repeats at the next level. Internal
transfers preserve leaf order. Only the final iteration changes leaf
counts. Parent pointers, allocation and exact internal grouping are
outside this inference.

## Implementation and comparison

Proof of change: the base computed a single split and left the input
shape stale. split_tracking_suffix returns the same hook output and
updates supplied leaf counts for its kept tree. A cut at 1 in 24
six-key leaves borrows one, giving [6,5]. A cut at 2 merges to eleven.
The integration test also exercises an empty edge at a separator,
a second prune, all rows discarded and invalid counts with a valid total.
Shape tracking ends below height two. Use split_known_shape there.

Test results: differential.rs compares descriptors, drain steps and
every surviving height-two leaf vector against rustc 1.95 BTreeMap
search probes from leaf-occupancy. The second prune uses the first
output directly. The reference experiment does not execute #115.
The experiment covers 3,144 initial cuts and 2,047 repeated cuts,
including 3,570 retained height-two vectors.
Runtime logs: checks.log includes two isolated mutations to merge
and redistribution thresholds and the corrected build.

## Reproduce

From the repository root on Linux x86-64:

```sh
d=research/work-items/RE-009-i3923-apply-block-emulation-115/suffix-repair
bash "$d/replay.sh"
bash "$d/controls.sh"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --release --test apply_block_emulation_115
make verify
make catalogue-check
```

No compiled comparison, normalization, relocation closure, registration
or gate requested. Initial topology must be supplied. No intervening
inserts, taller trees, unwind or allocation failure modeled. Next
establish how a new maximum insertion changes retained leaf occupancy
between block applications.
