# RE-010 #3914 — Ordering the retained tag 95 payload

Linux x86-64 node #115, l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fbba4e4cfbbb354d3f52d107819f5f95f7fadd30.

## Evidence

Change types: non-ui

Proof of change: The previous local equality path ended at 0x53786c0.
The search calls 0x4d3bbe0 at 0x537871d with stack record first.
Outer table 0x91310c slot 75 selects 0x4d3c4b5, advancing both
pointers by eight before jumping to 0x4d3caa0. RE-072 recorded
static boundaries. The bound here includes 5, giving six slots.
The first words encode selectors, with all words through 2^63
selecting the collection. Slots 1 and 5 subtract bytes directly.
Using bool for these two slots is an inference restricted to inputs
0 and 1. Conversion returns the original payload for other bytes.

Runtime logs: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-order/check.sh`.
offline.log includes hashes, versions, FDEs, target instructions and
ELF relocations. Text file offsets equal VA minus 4096. Table offsets
equal VA. Only reconstructed Rust tests execute.

## Implementation and comparison

Test results: New tag95_order.rs uses derived Ord with a separate
sequence order. The library probe produced 133 bytes with an indirect
tail jump. Two optimized binary objects agree. Their complete compare
symbol matches 121/132 raw and 132/132 after placement over
[0x4d3caa0,0x4d3cb24). No masks. Apply S+A-P to the three recorded
fields and all six PC32 table entries. The 24 table bytes agree.
Controls detect changes to an opcode, each field and every slot.
See candidate.json and plain compiler and placement hex for controller
registration as a component-specific derived comparison. No shared
dependency body is included. The memcmp slot is a GLIBC import.

The tail destination 0x4e02ca0 calls 0x4e5c5a0. Key comparison
precedes unsigned value order, with exhaustion handled separately.
Sequence order models this over initialized collections. Placement
uses observed destinations and does not establish nested body identity,
iterator fault equivalence, source enum identity or global layout.
No gate requested. Next verify tree search decisions using the retained
payload and the actual caller return tests.
