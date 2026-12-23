RE-007 · node #115 drops of values that own ring-or-B-tree maps (18 functions)
=============================================================================

- Component ID: risk state, order book and rust-core drop glue (issues 3916, 3915 and 3929).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2 and
  tikv-jemallocator 0.6.0, locked in probe/*/Cargo.lock; own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change.

Registered (14,940 bytes)
-------------------------

| Address | Bytes | Probe type | Context |
|---|---|---|---|
| 0x2308660 | 1,148 | `house` value | 4 units, `vectors` feature |
| 0x59516e0 | 827 | `house` value | 4 units |
| 0x26adfb0, 0x5631080 | 1,150 each | `house` value | 5 units |
| 0x5b22a80 | 359 | `Box<Boxed>`, passed by value | `values`, 16 units |
| 0x2310cb0, 0x5956d60 | 162 each | `Option<Pair>` | `values`, 2 units |
| 0x5955ab0 | 1,143 | `Elem` | `values`, 2 units |
| 0x26b3800 | 1,095 | `Elem` | `values`, 16 units |
| 0x2313e10 | 2,119 | `Option<Named>` | `values`, 2 units |
| 0x3d12720 | 1,187 | `Risk` | `values`, 16 units |
| 0x5949730, 0x594b7c0 | 1,080 each | `Book<E278>`, `Book<E288>` | `values`, 2 or 16 units |
| 0x24b04a0 | 577 | `Report` | `values`, 2 or 16 units |
| 0x5a8b630 | 522 | `Arc<Shared>::drop_slow` | `values`, 16 units |
| 0x266bd90 | 595 | `DedupSortedIter<u64, Val>::next` | `values`, 16 units |
| 0x2324770, 0x5b4e590 | 292 each | `Vec<(u64, Val)>::drop` | `values`, 16 units |

Observations
------------

0x230f810 (registered by [RE-010-i3919-exchange-house-drop](../RE-010-i3919-exchange-house-drop/)) drops a slice of
0x510-byte clearinghouse elements. It calls 0x2308660 for the 0x130-byte value at +0x378. 0x5955ab0 and 0x26b3800
drop one such element; they call 0x59516e0 and 0x26adfb0 for the same value. Offsets of the element, in drop order:

| Offset | Value | Drop |
|---|---|---|
| +0x0 | Vec of 0x20-byte rows that start with a string | inline |
| +0x30 | ring (0x48-byte rows) or tree | 0x585c480 / 0x524d510 |
| +0x18 | string or byte vector | freed |
| +0x60 | value of 0xe8 bytes | 0x5954ff0 / 0x26b2cd0 |
| +0x148 | value of 0x190 bytes ([tail packet](../RE-007-node115-clearinghouse-tail-drop/)) | 0x5954a10 / 0x26b26d0 |
| +0x2f8 | ring (0x18-byte rows) or tree | tree 0x5244c40 |
| +0x4c8 | B-tree set | inline, dying_next 0x51e1590 |
| +0x318, +0x338, +0x358 | ring (0x10-byte rows) or tree | inline, dying_next 0x51db960 |
| +0x378 | the two-variant value | 0x59516e0 / 0x26adfb0 |

The two-variant value uses the capacity niche at +0x0. When it is set: a ring-or-tree map at +0x8, one at +0x28 and a
B-tree at +0x58. Otherwise: a box at +0x128 (0xb0 bytes: two strings, a map at +0x30, a map at +0x50), an IndexMap
with 0x28-byte buckets at +0x0, an optional pair of maps at +0x90 and an IndexMap with 0x30-byte buckets at +0x48. Its
two abort blocks for a panic during cleanup are one for the enum and one for the box: with the variants written as
named structs rustc emits a third block and the probe is 6 bytes too long (833 and 1,156).

The four bodies of this value come from one source. They differ in whether the IndexMap drops are called or inlined
and in how the capacity is tested. Both follow the codegen unit that holds RawVec::drop and the hashbrown table drop.

Other values: 0x2313e10 drops an optional value of strings at +0x0 and +0x18, maps from string to u64 at +0x30, +0x70,
+0x90 and +0xb0, and the box's nested map type at +0x50. 0x3d12720 and the two order-book bodies hold maps whose tree
nodes keep the vector array at +8, before the keys: the key array is 220 bytes ([u8; 20] keys); 24-byte keys put the
vectors at +0x110 instead. 0x24b04a0 ends with a non-null pointer at +0x58 whose target's first word points to a table;
the first entry of the table is called with the pointer.

Inference and unknowns
----------------------

No field or type name is recovered; the names above are the probe's. Keys and values are fixed only by row size and by
the callee that runs. The unit counts and the `vectors` feature are build conditions of the probe, not findings about
the node's crate graph. Static users in the probe only keep callees out of line.

Relocations are in [records.json](records.json): 372 fields, of which 262 equal, 45 stand-ins and 65 calls to a
registered window. Each stand-in is named after one node callee; for the copies the destination is another function,
which the record names. The vendor path in the panic locations is set with a path remap in build.sh; file, line and
column come from the locked hashbrown 0.15.2 source.

Controls: `packet.py --check` rejects 804 one-bit changes outside the relocation fields and 18 one-byte shifts.
Not matched with the same types, no window claimed: 0x5b1bb70 (795 bytes, the two-variant value with the box drop
called), 0x5954ff0 (669 bytes; probe 637 or 701) and 0x266cb20 (921 bytes; probe 602 or 1,590).

Reproduce
---------

    bash research/work-items/RE-007-node115-map-owner-drops/build.sh OUT
    python3 -B research/work-items/RE-007-node115-map-owner-drops/tools/packet.py research/work-items/RE-007-node115-map-owner-drops --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-007-node115-map-owner-drops/tools/packet.py research/work-items/RE-007-node115-map-owner-drops --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-007-node115-clearinghouse-tail-drop. Raw output: [offline.log](offline.log).

Owner correction (2026-12-23, issue 11390)
------------------------------------------

The four windows whose compiled items are defined in alloc (Vec::drop at 0x2324770 and 0x5b4e590,
DedupSortedIter::next at 0x266bd90, Arc::drop_slow at 0x5a8b630) carry dependency rust-alloc, the crate that defines
the item; the 14 drop_in_place glue windows keep rust-core. packet.json and the shard changed only in that tag; bytes,
extents, labels and components are unchanged. The rerun of packet.py --check after the change is appended to
offline.log.
