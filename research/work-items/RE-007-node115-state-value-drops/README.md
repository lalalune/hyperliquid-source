RE-007 · node #115 drops of further map-owning state values (8 functions)
========================================================================

- Component ID: risk state, order book and rust-core drop glue (issues 3916, 3915 and 3929).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2 and
  tikv-jemallocator 0.6.0, locked in probe/*/Cargo.lock; own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change. Continues
  [RE-007-node115-map-owner-drops](../RE-007-node115-map-owner-drops/), which listed the first three as unmatched.

Registered (7,416 bytes)
------------------------

| Address | Bytes | Probe type | Context |
|---|---|---|---|
| 0x5954ff0 | 669 | `States` | `states`, 3 units |
| 0x5b1bb70 | 795 | two-variant value with a second owner of its box | `boxed`, 5 units |
| 0x266cb20, 0x4d5db60 | 921 each | `DedupSortedIter<Key, (L1Map, L1Map)>::next` | `dedup`, 3 units |
| 0x59599d0 | 804 | `Orders` | `orders`, 6 units |
| 0x29ee570 | 1,320 | `Info` | `info`, 2 units |
| 0x242c100, 0x242e2e0 | 993 each | `Book`, element of 0x278 or 0x288 bytes | `book`, 4 units; `wide` feature for the second |

Observations
------------

Offsets of the dropped fields, in drop order. "Map" is a ring of rows or, in the capacity niche, a B-tree.

- 0x5954ff0 (value at +0x60 of the 0x510-byte clearinghouse element): IndexMap at +0x0 (0x98-byte buckets), B-tree at
  +0xb0, map at +0x90 (0x10-byte rows, tree drop 0x52448f0), nested value 0x59576c0 at +0x48, B-tree at +0xc8. The
  IndexMap and the two B-trees are dropped inline.
- 0x59599d0: an array of two maps at +0xa8 and +0xc8 (0x88-byte rows, ring drop 0x5859230), nested values 0x594a950 at
  +0x0 and 0x5954130 at +0x38, a vector at +0x80 of optional 0x110-byte rows that own two vectors, and a map at +0xe8
  (0x70-byte rows, ring drop 0x585f000, tree drop 0x524c780).
- 0x29ee570: vectors at +0xb8, +0x128, +0x140, +0x198 and +0x1b0, a map at +0x1c8 (0x80-byte rows with a string), a
  B-tree at +0x200 and nested values 0x29ef6b0 at +0x158 and 0x29f4240 at +0x10.
- 0x242c100 and 0x242e2e0: B-tree at +0x98, optional B-tree at +0x0, vectors at +0x20 (0x20-byte rows), +0x38 (elements
  of 0x278 or 0x288 bytes, dropped by 0x23007c0 or 0x23023a0) and +0x50 (0x28-byte rows), and a map at +0x68 whose rows
  own a vector of 8-byte items. No landing pad covers the element drop, so the element drop cannot unwind there.
- 0x266cb20 and 0x4d5db60: duplicate keys are skipped by comparing a u64 and then 20 bytes; the dropped duplicate owns two
  maps, the second with a tree drop out of line.

Two compiler conditions decided the last bytes. First, the owner keeps a capacity in a register across a call only when
no callee captures or writes the owner. Real drop glue reads headers and passes on loaded pointers, so the stand-ins of
`orders` and `info` do the same; stand-ins that passed on their own address gave 812 bytes for 0x59599d0 and 1,333 or
1,352 for 0x29ee570. Second, the order-book cleanup path calls the optional B-tree's drop out of line with the B-tree
drop inlined into it. That needs the tree code in the owner's codegen unit and the ring code in another one; the eight
VecDeque consumers of `book` arrange this. With both in other units the probe has 1,000 bytes.

Inference and unknowns
----------------------

No field or type name is recovered; the names above are the probe's. Keys and values are fixed only by row size and by
the callee that runs. Unit counts, features and the consumer functions are build conditions of the probe, not findings
about the node's crate graph.

Relocations are in [records.json](records.json): 156 fields, of which 110 equal, 26 stand-ins and 20 calls to a
registered window. Those 20 are identified by the registered window at the destination only: the probe's own copy of the
callee (B-tree iteration) compiles to a different body, so they are not counted as equal. Each stand-in is named after
one node callee; for the copies 0x4d5db60 and 0x5b1bb70 some destinations are other functions, which the record names.
The vendor path in the panic locations is set with a path remap in build.sh.

Controls: `packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts; counts in
[offline.log](offline.log). Not matched, no window claimed: 0x38fb430 (520 bytes: a string, a map whose rows hold a map,
and a map of 0x20-byte rows; nearest probe 440 or 456 bytes, where the outer B-tree's drop is called instead of inlined)
and 0x5b1b440 (521 bytes; the probe calls the option drop out of line).

Reproduce
---------

    bash research/work-items/RE-007-node115-state-value-drops/build.sh OUT
    python3 -B research/work-items/RE-007-node115-state-value-drops/tools/packet.py research/work-items/RE-007-node115-state-value-drops --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-007-node115-state-value-drops/tools/packet.py research/work-items/RE-007-node115-state-value-drops --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-007-node115-clearinghouse-tail-drop.

Owner correction (2026-12-23, issue 11390)
------------------------------------------

The windows whose compiled items are defined in alloc (DedupSortedIter::next at 0x266cb20 and 0x4d5db60) carry dependency rust-alloc, the crate that defines the
item; the drop_in_place glue windows keep rust-core. packet.json and the shard changed only in that tag; bytes, extents,
labels and components are unchanged. The rerun of packet.py --check after the change is appended to offline.log.
