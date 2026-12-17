# RE-008 #3926 — retained caller after interrupted block destruction

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e4c86e43c865d6e347115b7055c6d019213b6a78. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/owner-unwind/check.sh`.
[Offline log](offline.log) includes toolchain, source hashes, static ELF VA
instructions and tests. No captured execution. Run the same packet with
base caller sources to reproduce [before.log](before.log).

## Evidence

The #115 FDE [0x5b2b500,0x5b2b5df) writes the error before releasing the
block. LSDA 0x3f42a4 routes 0x5b2b57e to 0x5b2b5a5. The list count is
decremented at 0x5b2b5ad. Zero reaches the same 0x64e4fa0 slot as normal
cleanup. Both paths resume at 0x5b2b5d1. The preceding weak decrement
at 0x5a8d83b and conditional free at 0x5a8d84c follow either parent
interruption per [parent-unwind](../parent-unwind/README.md). The decoder
rejects a changed landing offset.

## Implementation and comparison

owners.rs and retained.rs share one remaining-field guard. The Rust
projection previously left counts [0,1] instead of [0,0]. The driver links
the validation-replay adapter rlib with local callbacks. Replay checks
compiler text, relocation roles and LSDA against adapter-unwind, including
the existing 223/223 placed adapter and 103/103 placed pair. No new masks.
Only strong counts, callback order and unwind state are differential against
that object. Weak counts, repeated child releases, seven tree positions and
72 stored bytes are checked against the static paths and prior packets.

Both profiles pass 46 rejection tags x 3 list counts x 4 weak combinations
x 7 interruptions = 3,864 comparisons each, plus the prior 27 tests per
profile and 2,160 adapter controls. Double panic, concurrent changes,
allocator failure and interruption within a tree remain excluded.
No new placement or gate. Next check cleanup within the tree iterator
when a drain stops after releasing a leaf.
