# RE-004 #3908 — paired updates on internal and leaf keys

Assets, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e3b40e9140082a3892ea1ce698c248bc45b62a91. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From root on Linux x86-64 with rustc 1.95.0, Python Capstone and binutils
as recorded in offline.log, run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-tree/replay.sh`.
Default linker. Only synthetic harnesses execute. Compile check.rs against
the base rlib with the same rustc commands to reproduce before.log.

## Evidence

Change types: non-ui
Proof of change: base lacked SideTwoStore. Both variants now select
the same value for distinct sorted keys and apply tag 418.
Runtime logs: offline.log and ../quantity-accumulation/offline.log
for original bytes in the complete FDE [0x2d301b0,0x2d3082e).
Test results: 2048 paired layouts per build at opt 0 and 3 plus
4096 accumulation and 6144 split-ring cases each and four Cargo tests.

ELF VAs minus 4096 give text file offsets. At 0x2d301fe zero minus
the descriptor word overflows only for bit 63 alone. That path loads
root and height at +8/+16. From 0x2d30205 to 0x2d30277 the unsigned
linear search reads count u16 at +1242, keys at +8 and child pointers
at +1248. Equality branches to 0x2d30373 with RSI = -104*(index+1).
Subtracting RSI and eight gives value +96+104*index even above leaves.
Null root and height underflow reach 0x2d3062e. Tag 418 joins at
0x2d3039a. The direct call at 0x2d3042c is outside this projection.

## Implementation and comparison

Seed 3908. The sibling static_flow decoder checks the full FDE digest
against the pinned ELF via its file hash. All search instructions visited
on synthetic trees of heights 0..2. INC modeled by ADD with dead flags.
Diagnostic calls assumed returning. All keys and 104-byte values compared
in order including 1455 hits, 395 internal and 1248 changed. A corrupted
96-byte step selects a wrong destination. Both optimized object extractions
of selected agree. At +0x26 and +0x79 rustc emits the same count and child
displacements, with different registers. The ring call has a GOT relocation.
BTreeMap is an inferred representation. No masks or whole-body comparison.

## Results and limitations

No registration or gate. Container allocation, outer lookup, diagnostics,
other tags and whole-ELF identity remain open. Next connect the selected
value to the 0x2a81550 call for formatted events.
