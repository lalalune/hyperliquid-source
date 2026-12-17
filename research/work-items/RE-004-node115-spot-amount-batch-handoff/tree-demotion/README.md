# RE-004 #3908 — tree removal and return to ring storage

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe390aacfcd30a454d53879cd1c4e7b260567de2. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root set
`d=research/work-items/RE-004-node115-spot-amount-batch-handoff/tree-demotion`.
Run `bash "$d/replay.sh"` and `bash "$d/controls.sh"`. Versions, Cargo.lock,
source hashes, ELF sections, FDEs and objdump ranges in offline.log.
Default linker. Synthetic records only. No captured code executed.

## Evidence

Change types: non-ui
Proof of change: base returned TreeSignal with the value still present.
The scheduled path now consumes it and reports TreeRemoval.
Test results: 2048/2048 fixtures at each of opt 0 and 3, nine Cargo tests.
Runtime logs: offline.log and controls.log.

ELF VAs, subtract 4096 for text offsets. See quantity-removal for the
caller chain. 0x2d2d1f6 calls 0x243f3e0 on descriptor +8. Unsigned
search uses keys +8, count +1242 and children +1248. A hit calls
0x1d60b80 with node, height and index, then decrements length at
0x243f50f. Null root and height underflow write 2 at result +34.
0x2d2d417 tests post-call length below 32 even on a miss. 0x237a500
allocates length times 112 and calls 0x244ea80 for successive slots.
The iterator descends left and follows right subtrees. The collector
reads +96+104*i and stops early on byte +34 equal to 2, draining
the remainder. 0x2d2d576 installs buffer, zero head and collected
length. Only then do 0x2d2d610 and 0x2d2d6a9 test absence and emptiness.

## Implementation and comparison

Seed 3908, decoded integer search on synthetic empty, leaf and two-level
trees, sibling threshold projection for 496 scheduled cases. Manual
projection of deletion, ordered iteration and branch effects from
decoded operands. Compared result, cleanup request, storage kind, length
and all remaining records. 339 internal hits, 410 demotions on miss,
234 errors after deletion and 74 truncated collections. Niche records
are corruption controls with no valid-input reachability claim.
Changing the threshold to inclusive diverges at byte 14201.

## Results and limitations

BTreeMap semantics inferred. No node shape, allocator, rebalance,
unwind, outer cleanup execution or machine identity claim. No masks,
registration or gate. Next project the successful removal into the
0x2a81550 conversion at 0x2d32c50.
