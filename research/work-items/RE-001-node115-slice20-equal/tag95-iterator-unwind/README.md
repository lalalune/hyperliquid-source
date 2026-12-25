# RE-010 #3914 — Distinguish the tag 95 iterator unwind records

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8d19c9b23271b32fd46b3af7af2811d8324f9a60. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-order-edges and tag95-native-edges stop at
the error calls. The unified order object and target equality body
both span 1699 bytes and have identical 27-byte language-specific
data areas (LSDA). Pairing on those two facts would be wrong.

Runtime logs: from root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-iterator-unwind/check.sh`.
offline.log contains tool versions, hashes, raw frames, call bytes,
compiler relocations, interpreted rules, tables and controls.
Static only. Text file offsets subtract 4096 from ELF VA. Frame
and table addresses equal file offsets. Object offsets are relative
to their sections. Follow PC-relative signed fields in the target
and .eh_frame PC32 section references in the object.

| Operation | Caller | Target range (end excluded) | FDE | LSDA | Compiler size |
|---|---|---|---|---|---|
| same | 0x4e07b61 | 0x4e55ff0..0x4e56693 | 0x1305b1c | 0x37e9f4 | 1619 |
| order | 0x4e02e2d | 0x4e5c5a0..0x4e5cc94 | 0x1305fd0 | 0x37eb98 | 1699 |

## Implementation and comparison

Test results: duplicate optimized objects agree. Each correct pair
agrees on all 16 interpreted frame states, including saved registers.
At calls CFA is rsp+80 for same and rsp+128 for order. The first
eight state offsets match. The final eight shift by 80 and 82 bytes
respectively. Both 15-byte epilogues match raw. The ordering shift
differs from the body delta of 81. After RET, the target uses r12
for a child load with an extra SIB byte and a three-byte alignment
NOP, versus r15 and a five-byte NOP in the object.

Excluding one compiler alignment byte per table, raw LSDA equality
is 16/27 and 17/27. Decode four ULEB rows per table and subtract
each function size from starts and nonzero pads only. All eight
rows then agree. Three landing offsets per body point to UD2 at
end minus 2, 4 and 6. The third row has no landing pad. An initial
seven-byte prefix assumption failed there because the range also
includes the previous short jump. Each range ends at the end of
its call. The extra order memcmp call lies outside these ranges.
All 32 one-bit field mutations break the decoded comparison.

No masks or code placement. Both complete body extent mismatches
remain. No personality implementation, runtime unwind behavior,
registration or gate claimed. Next compare the child-load register
assignments throughout the final right-tree descent.
