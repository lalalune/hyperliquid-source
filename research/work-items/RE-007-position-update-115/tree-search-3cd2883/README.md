# RE-007 #3916 risk | Physical lookup after position promotion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 032dcdc728070efc9ea050cee973f3eaa17ff1e7 represented promoted
rows only by logical order. Independent MIT Rust in
src/node115-position-transition/src/tree.rs now locates a physical
node, remaining height and slot in a rebased byte image.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-search-3cd2883/replay.sh`.
[Offline log](offline.log) records hashes, locked builds, tools, ELF
section, FDEs, focused disassembly and comparison counts. Static decoding
and synthetic Rust probes only. No dependencies added.

## Evidence and comparison

ELF VAs, text file offset VA minus 4096. Call 0x3cd9429 passes key in
RDX and collection in RSI. Inside the 0x3cd25c0 FDE, a high-bit-only
sentinel and length at least 32 take 0x3cd270d to 0x3cd286e.
Starting there, trace.py propagates decoded operands and flags to
0x3cd2943. R15+8 addresses the root word followed by height. The
16-bit length at +0x322 controls the scan. RCX starts at minus one,
so the +0x2d0 displacement selects first key +0x2c8. SETA and SBB
produce 1 for greater, 0 for equal and 255 for less. A miss consumes
one height level and takes edge +0x328+8*slot unless subtraction
borrows. Occupied tag 1 returns node, height, slot and header pointer.
Tag 0 returns header, key, leaf or null, zero and slot. The null case
ignores the last word (incoming RCX), consistent with 0x3708e94.
Slot capacity 11 follows the key span and 0x3708f23.

All 5569 synthetic cases agreed, including 598 occupied (66 internal),
4970 leaf misses and one null root. Fixtures exercise counts 0..11,
heights 0 and 1, unsigned endpoints and keys across bit 63. Some
shapes isolate dispatch below the normal collection size threshold.
Both mutations diverged. 25 tests passed per profile. Invalid storage
rejection is local policy. No tree construction, small-tree conversion,
compiled comparison, masks, registration or gate claimed. Next follow
0x3708ec8 into insertion for a nonfull leaf.
