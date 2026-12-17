# RE-010 #3914 — Tag 95 nested state construction

Linux x86-64 #115 l1-shared SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5f3b9ca156c1a159a925c81c68bdb23abcba802 left selector 2
as a callback. Added src/node115-slice20-equal/tag95_headers.rs
and exported it to implement that callback through the next call.

## Evidence

Change types: non-ui

Proof of change: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-headers/check.sh`.
[offline.log](offline.log) retains build versions, full disassemblies,
hashes and checks. Static ELF reads only, file offset = VA minus 4096
for text. See sibling tag95 for the path to 0x5379d4e. Its direct
callee FDE [0x4e079e0,0x4e07b6f) has two returns. Mismatched +24
counts yield false. Otherwise 0x4e07b61 passes RSP and RSP+72 to
0x4e55ff0 and forwards its result.

Both headers have four little-endian words. Names are inferred.
First word 2^63 selects kind 0 or 1 according to whether +8 is
zero or nonzero. Otherwise kind 2 uses two ranges at stride 32.
A nonempty head at or beyond capacity subtracts capacity once.
Arithmetic wraps at 64 bits, including synthetic invalid inputs.
All nine stores per side are modeled even where liveness is unknown.
For nonempty kind 2 the final left word holds capacity minus
adjusted head. The right holds end index for a single span or count
for a split. Empty left kind 2 branches at 0x4e07a31 to 0x4e07a58,
bypassing the R11 definition before the store at 0x4e07aaa.
The initial model assumed capacity there. Static replay exposed
the undefined input and the model now accepts incoming R11 explicitly.
This is an observed spill, with no inferred caller ABI obligation.

## Comparison and limits

Test results: Capstone operand replay visited 110/110 target and
119/119 probe instructions. Inputs covered all nine kind pairs,
entry R11 values 0, 123 and u64::MAX, empty, wrap, overflow and
unequal counts. 10206/10206 decisions agreed between target dataflow,
probe dataflow and independently compiled Rust. 3402 early exits,
6804 callbacks, 122472 argument words checked. Six single-bit
changes detected. Debug and release passed 21 tests each, Clippy
and fmt passed. The decoder covers only these instruction forms.
Initial harness fixes included indexed LEA, ESI alias, fixture
suffix length and selecting the displacement byte for mutation.

Runtime logs: offline.log. Duplicate optimized objects identical.
Full bodies differ (399 target, 444 probe). 33 equal bytes at
corresponding offsets in the overlap, no masks. Target direct call
versus probe GOTPCREL compare relocation at +0x1b0. Probe takes
the extra input in RDX. No registration, ABI match, runtime,
downstream comparator equivalence or gate requested. Next trace
which final words affect the decision at 0x4e55ff0..0x4e56693.
