# RE-010 #3914 — What selects the two sequence comparisons?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Component l1-shared.
The parent packet binds the raw_signature_tracker.rs Location and both
direct calls. It left their containing record and dispatch unresolved.

## Reproduce

From repository root, run
`bash research/work-items/RE-001-node115-slice20-equal/tag56-pairs/check.sh`.
The lockfile is src/node115-slice20-equal/Cargo.lock. Tool versions and
source digest are in offline.log. Only the independent Rust tests run.
To inspect the static decode use `python3 research/work-items/RE-001-node115-slice20-equal/tag56-pairs/replay.py --dump`.

## Evidence

Change types: non-ui

Test results: offline.log records six tests each in debug and release,
Clippy, both readelf FDEs and six rejected one-bit changes after artifact
authentication. The controls change table selection, word offset, call,
second count, branch and leaf stride in memory.

Proof of change: target.txt shows the previously unmodeled selector and
word guard. ELF VAs use file offset VA for .rodata and VA minus 0x1000
for .text. Within [0x5378220,0x537aa59), 0x53785b0 and 0x53786af load
the first word at R13 and bypass dispatch for 134. At 0x5378767 both
that word and [RSP+8] map to 77 below 20, otherwise word minus 20.
Different indices branch to 0x5379d60. Equal indices through 112
use signed dwords relative to 0x922128. Only slot 36 of 113 addresses
0x5379190 (0x922128 + 0x4a57068). Both raw words must therefore be 56.

Runtime logs: [offline.log](offline.log) and [target.txt](target.txt).
The two bases are R13 and RSP+8. At +0x38 the qwords must match.
Pointer/count pairs +0x10/+0x18 then +0x28/+0x30 feed the complete
leaf [0x5436860,0x54368b6). A failed guard or either false AL reaches
0x5379d60 and calls 0x53dbda0 with RSP+8. Second true AL reaches
0x53786c0 and tests another word at +0xf0. Payload interpretation in
src/node115-slice20-equal/tracker.rs assumes valid slices. Each count
matters independently even when concatenated bytes agree.

## Results and limitations

One selected slot mapped, two direct call targets confirmed, no masks.
The Rust comparison replaces a leaf-only model for this branch. Tests
cover all word bits, split boundaries, empty pairs and changed lanes.
No new compiled window to register. The leaf already has a registry entry.
No full caller, cleanup, allocation, unwind equivalence, protocol name,
runtime or gate claim. Next resolve which other slots compare fixed fields.
