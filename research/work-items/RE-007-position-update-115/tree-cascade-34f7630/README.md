# RE-007 #3916 risk | Position split propagation through full ancestors

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base defdf513f044252f21c3b14431fe41567f350bb8 returned NeedsSplit
when the leaf and its parent were both full. Independent Rust in
src/node115-position-transition/src/tree.rs now carries that promotion
to the first available ancestor or a new root.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-cascade-34f7630/replay.sh`.
See [offline log](offline.log) for hashes, tool versions, flags,
FDEs, GOT relocations, raw bytes and results. No dependency changes.
The probe extends tree-root-3708ee4/probe.rs to a u16 input length.
cascade.py extends tree-parent-34f75b0/parent.py, propagating Capstone
operands over disjoint scratch memory with successful contiguous
zero-filled allocations and modeled copy calls. No captured code runs.

## Evidence

Change types: non-ui
Test results: 30 locked tests each in dev and release. Default and
optimized probes each matched 4076 updates, 406 leaf and 46 internal
splits, 102341408 bytes. No normalization masks.
Proof of change: same probe rejects the base with NeedsSplit. Mutating
a promoted row and corrupting moved child storage diverge at stream
offsets 524167 and 514264. A sentinel internal pivot is rejected
before mutation in a local guard test.

Text VA minus 4096 gives file offset. Search at 0x3cd286e supplies
the vacancy to the 0x3cd9494 and 0x3708ec8 call chain. In the
0x34f7150 FDE, a full parent falls through 0x34f75dd. Its incoming
edge 0..4 selects pivot 4, 5..6 selects 5, 7..11 selects 6.
At 0x34f7630 allocation size is 904. At 0x34f7771..0x34f77b7 the
child copy includes one more pointer than the count of right keys.
The loop at 0x34f77c0 repairs both backlinks and indices starting
at zero. The lower promotion enters the selected half at 0x34f7834.
After edge repair the saved parent row is tested against marker 2
at 0x34f7aae. A live pivot continues at 0x34f75b0 with the next
parent or grows the root at 0x34f7b25. The outer count increments once.

Rust reserves offsets bottom up and applies splits top down. This
lets repaired edges route lower promotions while the original pivot
bytes are still available. Compare finished images including inactive
bytes and returned rows after every operation. Absence uses marker 2
with zero padding. Twelve series isolate all full-parent edges, then
three 650-key modular strides with four replacements each exercise
heights through three. This covers valid ordered trees under the
stated allocation convention. Intermediate writes, helper triples,
allocator internals and malformed target behavior remain unverified.
No compiled placement or gate requested. The alloc helper already
has a catalogue record. Next connect physical updates to the caller's
logical position count and ring representation.
