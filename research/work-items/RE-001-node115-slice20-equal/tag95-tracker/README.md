# RE-010 #3914 — Tag 95 tracker decision and right cleanup

Linux x86-64 node #115, l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 249842554c5cb6020661f3f783bd1fd110729f25 had three separate
predicates and no right cleanup handoff. The new independent Rust
src/node115-slice20-equal/tag95_tracker.rs joins those predicates
without a caller-supplied equality decision.

## Evidence

Change types: non-ui

Proof of change: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-tracker/check.sh`.
Runtime logs: [offline.log](offline.log) includes versions, FDEs,
input and output hashes, ELF relocations and the selected blocks.
Static target inspection only. Text file offsets are VA minus 4096,
rodata offsets equal VA, location record offsets are VA minus 8192.
Replay reuses the sibling tag95 and tag95-headers static checks,
then feeds actual header stores into tag95-records/replay.py and
propagates its result back through both AL consumers. See that
packet for the full comparator disassembly and unequal extents.

Observed success continues at 0x53786c0. Failure passes RSP+8 at
0x5379d65 to 0x53dbda0. Given tag 95 on both sides, table 0x923c44
slot 75 selects 0x53dbf19. Adding eight gives RSP+16, the same
right payload used by the comparison. Tail jump 0x53dbf24 enters
[0x53dc0b0,0x53dc16b). First word zero or above 2^63 returns,
including the comparison alias 2^63+3. Smaller positive words
produce (base, capacity shifted left five modulo 2^64, 0) via
slot 0x64df4a0. Exactly 2^63 builds a state for 0x51dcbd0.
Only words 0,4,8 are written for a null base. The loop at
0x53dc150 repeats on nonzero first output. Release and drain
are inferred roles. The Rust action describes the first handoff.

The three missing-parent edges use 0x64a3718, pointing to
alloc/src/collections/btree/navigate.rs at 534:47. The nonempty
wrong-kind edge uses 0x64a2068 at 161:36. All four call through
0x64df830 to 0x1680c10, which forwards the Option unwrap message
through 0x64df730. These target-side references support the tree
interpretation. They do not establish a compiled dependency match.

## Implementation and comparison

Test results: 6528/6528 joined results agreed across the Rust
executable and static projections. Each result checks the destination,
argument presence mask and all applicable words. 736 continuations,
2905 returns, 1546 release and 1325 drain handoffs, 16 errors.
326 comparator PCs and 41 cleanup PCs visited in this joined set.
Five cleanup operand mutations detected in addition to the earlier
selector and builder controls. Debug and release each passed 25 tests,
Clippy and fmt passed. Initial replay needed a NOP case. Compiling
under different archive names differed at byte 818. Two builds with
the same output name are identical.

No masks, single-body comparison, registration or gate proposed.
The optimized decide symbol spans 840 bytes across a projection
of several target bodies. Error sites are returned as data. No
target allocation, destruction, panic or full tracker search was run.
The comparison uses R11 zero since kind 2 ignores the spill. Tests
include synthetic aliases and malformed counts without inferring
constructibility. Next trace the writes and terminal output of
0x51dcbd0..0x51dcf7a for the empty and final tree entries.
