# RE-007 #3916 risk | Which tree retires during position writeback?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base aacded50718b0fabed4dd14f7ebbd886901f64b3 reported only source releases.
Independent Rust in src/node115-position-transition/src/physical.rs now
reports image-relative offset, size and owner across the three trees.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/writeback-releases-3cd2689/replay.sh`.
offline.log includes hashes, versions, FDEs, raw selected disassembly
and test output. Static parsing and synthetic Rust only. negative.log
preserves the initial comparator failure on a ring result after residual
insertion. The prior residual loop requires promotion or a tree destination.
Restrict that loop accordingly and compare short all-shared results directly.

## Evidence

ELF .text file offsets equal VA minus 4096. In 0x4205f50..0x42065c8
the cloned cursor advances at 0x420610d. Removal at 0x42061db can
retire the source before arithmetic at 0x4206208. Occupied and residual
calls at 0x4206223 and 0x42064cc reach 0x3cd9410. Its 0x3cd9429
lookup enters 0x3cd25c0. For tree length below 32 the stores at
0x3cd2609 and 0x3cd2611 detach the root and clear the length. The
0x3cd2689 collector advances through 0x3db0fb6 and 0x3db1086 before
0x3cd26e3 installs ring storage. The loop at 0x3cd26d6 sees the
cleared iterator. No second release. Inference for valid nonempty
residual trees: the first descent yields a row without a free, so
the destination can be collected before constructing the residual cursor.

## Implementation and comparison

Change types: non-ui
Proof of change: compare.py combines the prior decoded clone, forward
cursor, count, insertion and residual models with widened arithmetic.
Short sources convert on a first miss before any hit. Larger sources
are disjoint. This lets the oracle decode all three original layouts
without assuming a deletion repair. Probe outputs include saturation
keys and kinds, ring shapes and rows or complete rebased trees.
Test results: 39 locked tests per profile, 74 cases per build, 385 hits,
799116 unmasked bytes and 1132 interleaved diagnostic markers plus
784 snapshot, 74 destination and 225 source releases. Four compiled
mutations rejected. Prior source allocator regression also passed.
Runtime logs: offline.log.

## Results and limitations

Valid disjoint images with live tags 0/1 and returning diagnostics.
No native allocator, error cleanup, full caller codegen, placement or
gate claim. Next resolve the tag-2 exit at 0x3db1017 during collection.
