# RE-010 #3914 — Check nonempty tag 95 collection order through both cursors

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ca610291eb15d622c7ccf8a1153a08c766f13e0e.

## Evidence

Change types: non-ui

Proof of change: tag95-search assumed equal empty collections and
tag95-order-cursors supplied a return byte. This replay checks the
actual decision inside [0x4e5c5a0,0x4e5cc94) after call 0x4e02e2d.
ELF text offsets are VA minus 4096. At 0x4e5cad0 the import at
0x64dfb50 compares 20 bytes. Model memcmp by sign. On equal keys,
0x4e5c605 compares unsigned words with SETA and SBB. Queue exhaustion
on the left tests both right spans at 0x4e5cb3b. For a right tree,
a final peek can ascend through parents and reach 0x4e5cc86 before
the prefix result at 0x4e5cba2. Right exhaustion first gives 1.

Runtime logs: Run from repository root
`bash research/work-items/RE-001-node115-slice20-equal/tag95-order-records/check.sh`.
offline.log records versions, FDEs, bytes, relocations, hashes and
controls. Only optimized Rust fixtures execute. Static operand replay
uses the observed widths for comparisons and low-byte decisions.
Upper bits of partial writes dead before reuse are discarded. Initial
replay lacked index-only LEA and the BP alias, both now handled.

## Implementation and comparison

Test results: The Rust harness compares the sibling unified Entries
probe and existing src/node115-slice20-equal/tag95_order.rs Sequence
on the same input stream. Duplicate executable builds agree. Both
decoded callers must supply the same live arguments. The replay pads
queue slots 5 through 8 with zero and repeats with all ones. Word 8
is loaded at entry even for queues. No tested decision changes.

All 1,533 decisions agree (1,086 less, 117 equal, 330 greater).
Fixtures cover all pairs of contiguous, wrapped and tree storage,
prefixes to 215 entries, differing padding, all key bytes against
opposing values and unsigned boundaries. Tree shapes are synthetic,
with five separators for larger trees. Native trees need only have
the same logical sequence. Separately, 2,387 static stress traces
from tag95-records include 149 stops at four first error calls,
without constructing malformed Rust collections. Combined coverage
398/415 instructions. Four mutations change 1,057, 1,412, 63 and
35 stress results respectively.

The full unified inner symbol is 1,699 bytes versus 1,780. One
extent mismatch, no masks, no matched registration or gate. No
panic execution, imported implementation identity or malformed
native behavior claim. Next resolve nine compiler references including
the four location records against the observed error paths.
