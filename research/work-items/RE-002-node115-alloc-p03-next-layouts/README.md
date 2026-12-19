# RE-002 node #115: a map row read from DedupSortedIter::next

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc) in three builds that differ only in the
codegen-unit count (16, 4 and 8; rebuild.py BUILDS), emits functions that equal complete `.eh_frame` FDEs of the node
with no registered window at discovery. Every byte outside the relocation fields and every exception table is equal.
[records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and their output. Every
function name in the records starts with the build that emitted it, for example `full-4:`.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `vec::IntoIter::drop` | 2 | 3 | 1,279 | 1,195 |
| rust-core | `drop_in_place of DedupSortedIter` | 1 | 3 | 684 | 612 |
| Total | | 3 | 6 | 1,963 | 1,807 |
<!-- /table -->

All windows are dependency code (`rust-alloc`, `rust-core`) and no first-party credit. Two windows (0x28279e0,
0x3d62af0) are on the `rust-alloc-p03` part list. The others are drop glue for the same row type that the same
build reproduces; they were allocated to other parts (rust-core-p02, rust-alloc-p05) by
address and had no window at discovery.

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

## Negative result

`DedupSortedIter::next` itself (0x26725c0 and its two copies) is not matched. In every build the probe inlines
`IntoIter::dying_next` into `next` (1,440 to 1,573 bytes, or `next` is inlined into its caller with 2 or 3
codegen units), while the node calls it (0x2444fa0, 938 bytes). A separate 938-byte `dying_next` for this layout is
emitted once the tree is also dropped and iterated elsewhere, but `next` still inlines its own copy. Adding
`L1Map` drops and `next_back` users did not change that and lost three of the drop windows, so they are not in
the probe.

## Unknowns

- The key and value types are layout stand-ins. Which first-party map holds these rows is not shown.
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
