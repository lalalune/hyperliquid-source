# RE-002 node #115: a map row read from DedupSortedIter::next

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc) in eleven builds (rebuild.py BUILDS): three that
differ only in the codegen-unit count (16, 4 and 8), two with the cargo feature `kv` (16 and 4 units) and two with the
cargo feature `rows` (4 and 16 units) one with the feature `rows2` (2 units) and one with the feature
`tables` (16 units) one with the feature `search` (16 units) and one with the feature `evr` (3 units), emits functions that equal complete `.eh_frame` FDEs of the node
with no registered window at discovery. Every byte outside the relocation fields and every exception table is equal.
[records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and their output. Every
function name in the records starts with the build that emitted it, for example `full-4:`.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `DedupSortedIter::next` | 5 | 9 | 6,427 | 6,287 |
| rust-alloc | `BTreeMap::bulk_push` | 1 | 1 | 2,446 | 2,314 |
| rust-alloc | `vec::IntoIter::drop` | 3 | 4 | 1,781 | 1,649 |
| rust-alloc | `BTreeMap::search_tree` | 2 | 2 | 1,120 | 1,104 |
| rust-alloc | `Vec::dedup_by` | 1 | 1 | 554 | 542 |
| rust-core | `drop_in_place of DedupSortedIter` | 1 | 3 | 684 | 612 |
| Total | | 16 | 20 | 13,012 | 12,508 |
<!-- /table -->

**Registered elsewhere (2026-12-23):** 0x3651d70, 0x36537b0 and 0x36571a0 are reproduced by this packet (records.json keeps
them) but are not registered from it: main registers the same extents from source rebuilds that carry the node type names
(RE-010-i3919-exchange-state-readers for 0x3651d70 and 0x36537b0, RE-008-staking-json-newtype-readers for 0x36571a0).
`register.py` skips them (ELSEWHERE) and the table above leaves them out.


All windows are dependency code (`rust-alloc`, `rust-core`) and no first-party credit. The `dedup_by` window 0x2eea240
is registered under the component `info-api`, whose margin-table builder calls it; the others under `foundation`. Fifteen windows are on the `rust-alloc-p03` part list: 0x28279e0,
0x3d62af0, the `next` windows 0x2673a20, 0x3652650, 0x4d5d130, 0x26725c0, 0x364f620, 0x4d5d4b0, 0x364ee50, 0x3651920 and
0x3655cf0, 0x3651d70, 0x36571a0, the `bulk_push` 0x35493b0 and the `dedup_by` 0x2eea240. The others are drop glue for the same row types that the same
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

## More rows and the out-of-line tree iterator (feature `rows`)

Observed in the node functions 0x364ee50 and 0x3651920 (`DedupSortedIter::next`, 467 bytes each, called once from the
`bulk_push` windows 0x3548080 and 0x3587ff0):

* Rows are 40 bytes: a `u64` key compared as one word, and an `L1Map` value of four words.
* A duplicate value is dropped inline. The ring arm frees `cap * 0x58` (0x364ee50) or `cap * 32` (0x3651920) bytes with no
  element drop. The tree arm builds a `btree_map::IntoIter` and calls `IntoIter::dying_next` in a loop (0x3911880 and
  0x3905690, 938 bytes each, registered by RE-002-node115-wave20-mono-link). Those use tree leaves of 0x3a8 and 0x140 bytes
  with `len` at 0x3a6 and 0x13e: eleven 84-byte and eleven 28-byte rows, so a `u64` key with a 76-byte and a 20-byte
  value of 4-byte alignment.
* Stand-ins: `u64 => L1Map<u64, [u32; 19]>` and `u64 => L1Map<u64, [u32; 5]>`.

Observed in 0x3655cf0 (`next`, 528 bytes): 64-byte rows, a 20-byte key compared with one 16-byte and one 4-byte
`pcmpeqb`, and a value whose first word is a `Vec` capacity (0x8000000000000000 is a `None` that frees nothing,
0x8000000000000001 the `None` of the peeked row) freed as `cap * 16` bytes, followed by two plain words. Stand-in:
`[u8; 20] => Pair<Option<Vec<[u64; 2]>>, [u64; 2]>`. The `rows-16` build also emits its `bulk_push` (0x35493b0, 2,446 bytes).

The node keeps `dying_next` out of line while `BTreeMap::drop` and the `IntoIter` destructor are inlined into `next`.
The probe gets that split only when the inner tree iterator has two more users (`call::tree_rows` and `call::tree_pop`
for the inner key and value) and the unit split fits: 2 units with that row alone, 4 units with all rows of the feature.
Scratch builds of this run, not kept as builds of the packet, gave (raw sizes in [scratch-sizes.log](scratch-sizes.log)):

| Extra users of the inner tree (`u64 => L1Map<u64, [u32; 19]>`) | 1 unit | 2 units | 4 units | 16 units |
| --- | ---: | ---: | ---: | ---: |
| none | | | 358 | 358 |
| `for` loop with early return only | | | 358 | 358 |
| `for` loop with early return and a `drop_in_place` pointer of the iterator | | | 405 | 1,156 |
| `L1Map` and `BTreeMap` drops | | | 358 | 358 |
| `tree_rows` and `tree_pop` | inlined | 467 | 1,228 | 1,156 |
| all of the above | inlined | 467 | 1,228 | 1,156 |

At 358 bytes `BTreeMap::drop` stays a call; at 405 bytes the iterator destructor stays a call; at 1,156 and more ThinLTO
imports `dying_next` into `next`. The same `rows-4` build also reproduces the first row's `next` (0x26725c0, 0x364f620,
0x4d5d4b0, 773 bytes), which the earlier builds of this packet did not: there, `dying_next` was inlined (1,440 to 1,573
bytes) or `next` was inlined into its caller. The inner tree leaf behind 0x364f620 (0x1c8 bytes) does not fit the
20 + 16-byte inner rows of that stand-in; the match does not depend on it, because `dying_next` is a call there.

## Rows with a 44-byte inner row (feature `rows2`)

Observed in 0x3651d70 (`next`, 708 bytes, called from the `bulk_push` window 0x3581510) and 0x36571a0 (742 bytes, called
from 0x3565200). Both drop a duplicate value inline: the ring arm frees `cap * 48` bytes with no element drop, and the tree
arm calls `IntoIter::dying_next` 0x3904b80 (938 bytes, registered by RE-002-node115-wave20-mono-link), whose leaf of 0x1f0
bytes holds eleven 44-byte rows. Stand-in inner map: `L1Map<u64, [u32; 9]>`.

* 0x3651d70: 64-byte rows, a 20-byte key compared with one 16-byte and one 4-byte `pcmpeqb`, and the value
  `Pair<L1Map<u64, [u32; 9]>, u64>`.
* 0x36571a0: 72-byte rows and a 16-byte key. The key compare tests the tag byte, then for tag 1 the word at +8, then for
  every tag the byte at +1: `enum Tagged { A(u8), B(u64, u8) }`. Value `Pair<L1Map<u64, [u32; 9]>, [u64; 3]>`.
  Scratch builds of this run gave 742 bytes that differ for `{ A, B(u64, u8) }` (`test dl,dl` / `je` instead of
  `cmp dl,1` / `jne`) and for `{ A, B(u64, u8), C }` (one byte: its branch skips the byte compare); a build with two
  such key types inlined `next` into its caller.

As with `rows`, the inner tree has `tree_rows` and `tree_pop` users, and the unit count matters: at 4 and 16 units
`next` is 1,427 to 1,478 bytes and 1,349 to 1,376 bytes (`dying_next` inlined); at 2 units both are equal to the node.
These sizes are in [scratch-sizes.log](scratch-sizes.log).

## The margin-table deduplication (feature `tables`)

0x2eea240 (554 bytes) is `Vec::dedup_by` over 56-byte rows with a 32-bit key, called once from 0x2eed5f0, the margin
table builder of [RE-012-info-meta-by-name-115](../RE-012-info-meta-by-name-115/README.md). That packet compares it as an
unregistered control (554 of 554 bytes after placing its three relocation fields). Here it is compiled from the same row
type, `(u32, (String, Vec<[u64; 2]>))`, and the same closure (on equal keys, swap the rows and drop the earlier one), copied
into `dedup_tables`. The `tables-16` build emits it out of line and equal outside its relocation fields.

## Two set searches (feature `search`)

Both are `NodeRef::search_tree` with the key comparison inlined; the `search-16` build emits them out of line and equal
outside their relocation fields (one GOT field each, the memcmp slot).

- 0x35be0b0 (568 bytes) searches a set of 21-byte, align-1 keys `(Action, [u8; 20])`. `Action` has 15 unit variants
  and a last variant holding an 8-value byte enum, so tags 8..=22 are the unit variants and 0..=7 the dataful one: the
  layout of the Hip3 deploy action of [dex-registry-sub-deployers-115](../dex-registry-sub-deployers-115/README.md)
  (15 plain actions, eight hip3Star actions). Its only direct calls are two at 0x469e541 and 0x469e593 in one
  unregistered function next to the dex-registry window 0x469e170 (sub-deployer selector and address membership); it
  is registered under component dex-registry with dependency rust-alloc. The stand-in `search::both` makes two
  lookups of one address, like that caller. The variant names are not known.
- 0x35bf190 (552 bytes) searches a set of 48-byte keys whose order is: a 20-byte address (memcmp, stored last at +0x18),
  then a two-variant enum with a word payload (the variant first, then the word unsigned), then a signed word. Its
  only direct call is from the insert 0x3900c50, registered by RE-002-node115-alloc-p03-drop-layouts with a layout
  stand-in key. Negative result: with `Option<u64>` in place of the two-variant enum the search is 565 bytes, because
  the tag is then tested as a bool (`test al,1`) where the node tests the whole word. The owner is not shown.

## A 48-byte inner row (feature `evr`)

0x36537b0 (711 bytes) is `DedupSortedIter::next` for a 20-byte key whose value is
`Result<VecDeque<(A, B)>, BTreeMap<A, B>>` (the L1Map layout) with 48-byte inner rows. Node 0x4d59cb0 is the same function for
112-byte rows, compiled by crate hl_evr1_a (3 units) of the harness `rsc6_enumvec_rv1` of
[RE-002-node115-sysroot-residual-census](../RE-002-node115-sysroot-residual-census/README.md). Their instruction streams differ
only in the row-size multiply. The feature `evr` copies the generic `g<A, B>()` of that crate and its four instantiations
into the probe and adds `g::<(u64,), [u64; 5]>()`; the rest of `keep()` is left out by `cfg` and the global allocator
is declared in the binary instead of the library, as in the harness. The `evr-3` build then emits the function equal outside
its relocation fields. Its only direct caller is the bulk_push 0x355d070, already registered from RE-002-node115-deps-wave-copies.
The split of the 48 bytes into inner key and value is not shown by this code (only the row size and the map drop call are).
Scratch sizes before the final form are in [scratch-sizes.log](scratch-sizes.log).

## Unknowns

- The key and value types are layout stand-ins (all rows). Which first-party map holds these rows is not shown.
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
