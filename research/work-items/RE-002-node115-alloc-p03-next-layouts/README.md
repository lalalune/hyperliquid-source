# RE-002 node #115: a map row read from DedupSortedIter::next

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc) in five builds (rebuild.py BUILDS): three that
differ only in the codegen-unit count (16, 4 and 8) and two with the cargo feature `kv` (16 and 4 units), emits functions that equal complete `.eh_frame` FDEs of the node
with no registered window at discovery. Every byte outside the relocation fields and every exception table is equal.
[records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and their output. Every
function name in the records starts with the build that emitted it, for example `full-4:`.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `DedupSortedIter::next` | 1 | 3 | 2,646 | 2,550 |
| rust-alloc | `vec::IntoIter::drop` | 3 | 4 | 1,781 | 1,649 |
| rust-core | `drop_in_place of DedupSortedIter` | 1 | 3 | 684 | 612 |
| Total | | 5 | 10 | 5,111 | 4,811 |
<!-- /table -->

All windows are dependency code (`rust-alloc`, `rust-core`) and no first-party credit. Five windows (0x28279e0,
0x3d62af0 and the three `next` windows 0x2673a20, 0x3652650, 0x4d5d130) are on the `rust-alloc-p03` part list. The others are drop glue for the same row types that the same
builds reproduce (0x59d37b0 is the `vec::IntoIter::drop` of the second row); they were allocated to other parts
(rust-core-p02, rust-alloc-p05, rust-alloc-lead) by address and had no window at discovery.

## How the row was found

Observed in the node function 0x26725c0 (`DedupSortedIter::next`, 773 bytes, also at 0x364f620 and 0x4d5d4b0):

* Rows are 0x50 bytes. The key is the first 20 bytes and is compared with one 16-byte and one 4-byte `pcmpeqb`:
  a `[u8; 20]` address.
* The value starts at +0x18. Its first word is a capacity whose value 0x8000000000000000 selects a B-tree
  (root, height, length follow) and whose value 0x8000000000000001 is the `None` of the peeked row. That is the
  `L1Map` stand-in of RE-001-node115-alt-l1map-rows (a ring or a tree).
* The ring buffer is freed with size `cap * 40` and no element drop, and the tree is emptied by calling
  `IntoIter::dying_next` with no element drop: rows of 40 bytes without drop glue, `([u8; 20], [u64; 2])`.
* The remaining 24 bytes of the value are copied as plain words: `[u64; 3]`.

Stand-in: `BTreeMap<[u8; 20], Pair<L1Map<[u8; 20], [u64; 2]>, [u64; 3]>>` built from a `Vec` of rows.

## A second row: a map of Bytes-released keys and values (feature `kv`)

Observed in the node function 0x3652650 (`DedupSortedIter::next`, 882 bytes, also at 0x2673a20 and 0x4d5d130). Each is
called once, from the `bulk_push` windows 0x353e480, 0x1ce80a0 and 0x4cdc1d0 of RE-001-node115-alt-l1map-rows
(20-byte key, `L1Map` value).

* When a duplicate key is skipped, its `L1Map` value is dropped inline. The tree arm builds a `btree_map::IntoIter` and
  calls 0x3938810, the tree-iterator destructor that
  [RE-002-node115-l1map-nested-drops](../RE-002-node115-l1map-nested-drops/README.md) reproduces for its 40-byte `Key`
  and 48-byte `Value` stand-ins. The ring arm calls 0x452d3a0, that packet uses for the slice destructor of the same rows.
* So the value is `L1Map<Key, Value>` with those stand-ins, copied here unchanged.

Negative results (scratch builds of this run, not kept as builds of the packet): `L1Map<u64, L1Map<u64, u64>>` (the
stand-in of the rows packet for the caller) gives 796 bytes, and `L1Map<Key, Value>` alone gives 785 bytes. In both,
`BTreeMap::drop` stays out of line with the iterator destructor inlined into it. The node form (882 bytes, equal outside
the relocation fields at all three addresses) appears once the tree iterator destructor has another real user:
`first_match` (a `for` loop with an early return) and a `drop_in_place` pointer. That code is behind the feature `kv`,
because adding it to the full builds changed their codegen and lost two of the `vec::IntoIter::drop` windows.
The `kv-4` build also emits the `vec::IntoIter::drop` of these rows (0x59d37b0, 502 bytes).

## Negative result

`DedupSortedIter::next` itself (0x26725c0 and its two copies) is not matched. In every build the probe inlines
`IntoIter::dying_next` into `next` (1,440 to 1,573 bytes, or `next` is inlined into its caller with 2 or 3
codegen units), while the node calls it (0x2444fa0, 938 bytes). A separate 938-byte `dying_next` for this layout is
emitted once the tree is also dropped and iterated elsewhere, but `next` still inlines its own copy. Adding
`L1Map` drops and `next_back` users did not change that and lost three of the drop windows, so they are not in
the probe.

A later check of the node tree leaf behind 0x364f620 (0x1c8 bytes, one array of 32-byte and one of 8-byte elements, parent at +0x160) points to inner rows of an 8-byte and a 32-byte field rather than the 20 + 16 bytes of the stand-in. Rows (u64, [u64; 4]) give 527, 1399 or 1436 bytes at 2, 4, 8 and 16 codegen units (scratch builds), still not 773.

## Unknowns

- The key and value types are layout stand-ins (both rows). Which first-party map holds these rows is not shown.
- Callee bodies are not compared.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-next-layouts/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-next-layouts/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-next-layouts/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_next_layouts.py
```

The build is offline from vendored crates. Nothing is executed.
