# RE-007 #3916 risk | Twelfth position in a promoted leaf root

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At ca6c1a66b31c48a2c9875894f94f26e1e4e9d29d a full leaf
returned NeedsSplit. Independent MIT Rust in
src/node115-position-transition/src/tree.rs now splits a leaf root,
grows the header and resumes insertion through physical search.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-split-34f7197/replay.sh`.
[Offline log](offline.log) records tool versions, hashes, FDEs, raw bytes,
relocations, locked development and release tests and two probe builds.
No dependency changes. Static decoding and synthetic images only.

## Evidence

Text VA minus 4096 gives file offset. Follow vacancy from 0x3cd9410 via
0x3708ec8. For length 11 the branches at 0x34f7197..0x34f71ca and
0x34f727c..0x34f72bf select an existing zero-based pivot in r13 and
the insertion slot at stack +8. The low byte at +16 selects a side.

| Vacancy | Pivot | Side | Local slot |
|---|---|---|---|
| 0 through 4 | 4 | left | unchanged |
| 5 | 5 | left | 5 |
| 6 | 5 | right | 0 |
| 7 through 11 | 6 | right | vacancy minus 7 |

The 808-byte sibling receives keys and 64-byte rows strictly above
the pivot via memcpy at 0x34f7396 and 0x34f73ad. Left length falls to
the pivot index. Conditional moves from 0x34f73fa select the insertion
node. Shifts use memmove. The saved pivot dword is compared with 2 at
0x34f7520. With live values and no parent, 0x34f7589 reaches 0x34f7b17.
The 904-byte internal root holds the saved key and entire row, left
and right links at +808 and +816. Both children acquire a parent at
+704 and u16 edge index at +800. Height increases once. The outer
0x3708f6c increments the total once.

## Comparison and limits

split.py extends the sibling Capstone data flow for the selected path.
Allocation returns consecutive offsets into zero-filled scratch space.
Model descriptor handoff and memcpy/memmove explicitly. Rust installs
the new root before re-searching the vacancy. Compare completed images
and result buffers after each operation, including inactive bytes under
that initialization convention. Marker dword 2 alone defines absence.

Four insertion orders times twelve vacancy slots give 48 splits.
Each series grows from empty, replaces all twelve rows and inserts
both unsigned extremes. Both ordinary and optimized probes matched
1248/1248 steps and 2360832 bytes each. Pivot and edge mutations
diverged at offsets 10296 and 10776. Local guards reject a sentinel
pivot and deeper split without mutation. No target malformed-state
behavior, allocator implementation, intermediate write ordering or
returned helper triple equivalence claimed. No normalization, compiled
identity, registration or gate requested. The helper is already catalogued
as an alloc dependency. Next trace promotion into a nonfull parent at
0x34f75b0 and repair shifted child indices.
