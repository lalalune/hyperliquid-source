# RE-007 #3916 risk | Promotion through a nonfull position parent

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 36d8c874e239c1c8621dd15eb2c133602a8b574c stops at NeedsSplit
on the second split. Independent Rust in
src/node115-position-transition/src/tree.rs accepts promotion while the
parent has room. Valid, ordered, disjoint rebased images only.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-parent-34f75b0/replay.sh`.
The [offline log](offline.log) records hashes, versions, raw disassembly,
FDEs, relocations, locked tests and comparison results. No new dependencies.
The probe runs Rust only. parent.py extends tree-split-34f7197/split.py
to propagate decoded operands over synthetic memory, intercepting successful
zero-filled allocations and memory copies. Descriptors and helper handoffs
are modeled explicitly. VA minus 4096 gives text file offset.

## Evidence

Change types: non-ui
Test results: 29 tests in each profile, two independent probe builds
(default and optimized), 7555 updates and 41084632 bytes per build.
Proof of change: replay includes the base failure and rejects corrupted
child indices and a flipped promoted row byte. An initial descending
fixture stopped at ten separators after 78 inserts. The corrected
82-entry case reaches eleven, also checked in the target trace.

From 0x3cd9429 search and the vacancy call at 0x3cd9494 through
0x3708ec8, the split helper reads the left child's parent at +704,
edge at +800 and parent length at +802. Below eleven, 0x34f75dd
jumps to 0x34f7c5b. Append skips all three memmoves. Otherwise
n minus edge keys, 64-byte values and child pointers shift one slot.
The first shifted pointer starts one slot later than the first shifted
key. At 0x34f7da7 the sibling takes that pointer slot. From 0x34f7dca
the remainder loop and four-way loop repair parent pointers and u16
indices through n+1. The Rust implementation traverses backwards for
the same final state. The caller increments total once at 0x3708f6c.

## Limits

715 leaf splits across 91 series, all 65 nonfull positive length and
edge combinations and all twelve leaf slots. Compare entire images and
returned rows after each operation with absence materialized as marker
2 and zero tail. No byte masks. Scratch writes, helper return triples,
malformed states and allocator internals are outside this comparison.
No compiled identity, registration or gate requested. The helper already
has an alloc catalogue record. Next trace 0x34f7630 for full parents.
