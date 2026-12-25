RE-007 · node #115 container drops: maps, vectors of enums, one shared value (14 functions)
=========================================================================================

- Component ID: node runtime, DEX registry, consensus and rust-core drop glue (issue 3929).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library, indexmap 2.7.1, hashbrown 0.15.2 and
  tikv-jemallocator 0.6.0, locked in probe/*/Cargo.lock; own probe code in [probe/](probe/).
- Claim status: observation for the byte comparisons, offsets, drop order and callees; inference for the stand-in
  types. Partial, no gate change. Same method as
  [RE-007-node115-state-value-drops](../RE-007-node115-state-value-drops/).

Registered (4,601 bytes)
------------------------

| Address | Bytes | Probe type | Context |
|---|---|---|---|
| 0x5a4c8a0 | 480 | `Sorted` | `writers`, 4 units |
| 0x29e2a60 | 375 | `Two` | `pair`, 6 units |
| 0x2ee4040 | 473 | `Arc<Shared>::drop_slow` | `shared`, 7 units |
| 0x2e04460 | 483 | `Q2` | `queue`, 6 units |
| 0x282abb0 | 444 | `vec::IntoIter<(u64, Vec<E58>)>::drop` | `rows`, 4 units |
| 0x59d1420 | 460 | the same | `rows`, 5 units |
| 0x2306c20, 0x277d550, 0x2c93090 | 236 each | `(u64, Vec<E58>)` | `rows`, 4 units |
| 0x2c91900 | 235 | `Vec<E58>` | `rows`, 4 units |
| 0x562c2f0 | 235 | the same | `rows`, 5 units |
| 0x562dc50, 0x59500c0, 0x5b18e20 | 236 each | the same | `rows`, 5 units |

Observations
------------

"Map" is a ring of rows or, in the capacity niche, a B-tree. Fields are in drop order.

- 0x5a4c8a0: maps at +0x3e0 and +0x400 (0x28-byte rows), record writers at +0x280 and +0x330 (0x5a4d200, which writes
  its last records when dropped), a nested value at +0x20 (0x5a50170).
- 0x29e2a60: two adjacent maps with 0x10-byte rows. The cleanup path tests an index flag before it drops the second
  one, as for an array; the probe with two separate fields has 362 bytes.
- 0x2ee4040: shared allocation of 0x60 bytes with vectors at +0x10 (0xa0-byte rows, 0x2ee7540), +0x28 (0x70-byte rows,
  vector drop 0x2eea9c0) and +0x40 (0x50-byte rows, 0x2ee8050).
- 0x2e04460: vector at +0x0 of 21-byte items without alignment, B-tree at +0xa0, map at +0x18 (0x38-byte rows that own a
  map; tree drop 0x247d7d0), map at +0x38 (0x50-byte rows, tree drop 0x246ee80).
- The other eight work on 0x20-byte rows with a vector at +0x8 of 0x58-byte values. Such a value has two variants, told
  apart by the capacity niche at +0x0: one is dropped by 0x22fc050 or 0x5b0c100, the other holds a string at +0x8 that has
  niche values of its own. One source gives all eight. With 4 units the string's test is one signed comparison (`jle`);
  with 5 units, where the vector buffer drop comes from another unit, it is `js` and `je`.

The place of the string variant matters: with it second of three (`B, A(String), C`) all eight match; with it first or
last, or written as nested options, the iterator body has the same length but other instructions.

Inference and unknowns
----------------------

No field or type name is recovered; the names above are the probe's. Rows and nested values are fixed only by size,
niche and the callee that runs. That the string enum has exactly three variants is an inference from the generated code.
In `queue` the two tree-drop stand-ins keep the owner's address, unlike the other stand-ins, because the node reads the
capacity again after the calls. Unit counts and consumer functions are build conditions of the probe, not findings about
the node's crate graph.

Relocations are in [records.json](records.json): 118 fields, of which 91 equal, 20 stand-ins and 7 calls to a
registered window. The last group is identified by the window at the destination only: the probe's own copy of those
callees compiles to a different body. Each stand-in is named after one node callee; for the copies at 0x562dc50,
0x59500c0, 0x59d1420 and 0x5b18e20 the destination is 0x5b0c100 instead of 0x22fc050, which the record names.

Controls: `packet.py --check` rejects one-bit changes outside the relocation fields and one-byte shifts; counts in
[offline.log](offline.log). Not matched, no window claimed: 0x563a360 (454 bytes; the node calls two reference-count
slow paths through the global offset table, the probe calls them directly), 0x2315b70 (379 bytes; the probe calls the
element drop out of line) and 0x5b1b440 (521 bytes; the probe calls the option drop out of line).

Reproduce
---------

    bash research/work-items/RE-007-node115-container-drops/build.sh OUT
    python3 -B research/work-items/RE-007-node115-container-drops/tools/packet.py research/work-items/RE-007-node115-container-drops --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-007-node115-container-drops/tools/packet.py research/work-items/RE-007-node115-container-drops --check

The build needs the locked crates in the cargo cache and downloads nothing. tools/ is copied unchanged from
RE-007-node115-clearinghouse-tail-drop.

Owner correction (2026-12-23, issue 11390)
------------------------------------------

The windows whose compiled items are defined in alloc (vec::IntoIter::drop at 0x282abb0 and 0x59d1420, Arc::drop_slow at 0x2ee4040) carry dependency rust-alloc, the crate that defines the
item; the drop_in_place glue windows keep rust-core. packet.json and the shard changed only in that tag; bytes, extents,
labels and components are unchanged. The rerun of packet.py --check after the change is appended to offline.log.

Vec<E58> drop (2026-12-24, issue 11390)
---------------------------------------

0x2c91900 (235 bytes, `rust-core-p05` part list, whose nearest-label column called it a tokio `Rx` drop) is
`drop_in_place::<Vec<E58>>` of the same 0x58-byte enum as the row drops above: it loops over the elements, calls the
stand-in `n115_22fc050` for the `M` variant, frees the `String` of `S::A`, and its cleanup path calls the out-of-line
`drop_in_place::<E58>`, whose node destination is 0x2304690 (registered by RE-002-node115-rust-core-drop-glue). The
only change to the probe is one more kept item in probe/rows (`K_VEC`); the 12 earlier windows rebuild unchanged. The
function has one caller, 0x2bf8a56, in an unregistered function before 0x2bf8ae0; owners.tsv gives the lead
`component:dex-registry` (rule callers-first-party), so the window takes component dex-registry, dependency rust-core,
like 0x282abb0. Logged in offline.log: 13 functions, 4,366 bytes, 3,922 raw-equal, 0 differences outside 125
relocation fields.

0x562c2f0 (235 bytes, `rust-core-p08` and lead lists) is the same `Vec<E58>` drop compiled in the `rows` context with
5 units, as the 5-unit row drops above: its niche test of the inner String is a sign test plus a zero test, and the
element call goes to 0x5b0c100 (stand-in `n115_22fc050`, as for 0x562dc50). owners.tsv: lead `component:dex-registry`
(callers-first-party, two callers 0x54d5726 and 0x54db3f6). No probe change. Logged in offline.log: 14 functions,
4,601 bytes, 4,136 raw-equal, 0 differences outside 132 relocation fields.
