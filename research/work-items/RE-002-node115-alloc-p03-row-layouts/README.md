# RE-002 node #115: library code for row layouts read from drop glue

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0, emits functions that equal complete `.eh_frame` FDEs of the
node with no registered window at discovery. Every byte outside the relocation fields and every exception table is equal.
[records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and their output.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| foundation | `L1Map from_unique_rows` | 2 | 15 | 4,641 | 3,945 |
| foundation | `L1Map remove` | 1 | 1 | 880 | 852 |
| rust-alloc | `BTreeMap::insert_recursing` | 6 | 7 | 35,170 | 33,630 |
| rust-alloc | `BTreeMap::from_iter` | 13 | 14 | 6,090 | 5,374 |
| rust-alloc | `Vec::from_iter` | 5 | 5 | 3,561 | 3,285 |
| rust-alloc | `DedupSortedIter::next` | 2 | 2 | 1,360 | 1,352 |
| rust-alloc | `vec::IntoIter::drop` | 2 | 3 | 697 | 633 |
| rust-alloc | `BTreeMap::insert_entry` | 1 | 1 | 455 | 423 |
| rust-alloc | `btree_map::IntoIter::drop` | 3 | 3 | 427 | 351 |
| rust-core | `drop_in_place of row` | 3 | 9 | 2,116 | 1,996 |
| rust-core | `driftsort_main` | 2 | 2 | 700 | 612 |
| rust-core | `drop_in_place of Vec` | 2 | 5 | 640 | 600 |
| rust-core | `drop_in_place of DedupSortedIter` | 3 | 3 | 627 | 575 |
| rust-core | `drop_in_place of VecDeque` | 2 | 2 | 608 | 584 |
| rust-core | `drop_in_place of btree_map::IntoIter::DropGuard` | 1 | 1 | 95 | 83 |
| Total | | 48 | 73 | 58,067 | 54,295 |
<!-- /table -->

Windows tagged `rust-alloc` and `rust-core` are dependency code and no first-party credit. `foundation` rows are the
constructor and the methods of the `L1Map` source that the
[bulk](../RE-001-node115-alt-l1map-bulk/README.md) and [rows](../RE-001-node115-alt-l1map-rows/README.md) packets hold.

## How the layouts were found

* The size of a B-tree leaf is `round8(8 + 11 * (key + value) + 4)`. The functions allocate or free it by that size, so
  it bounds the sum of key and value size.
* The drop glue of a value shows its heap fields: the offset of each capacity, the element size of each buffer, and the
  leaf size of each nested tree. The probe declares those fields at those offsets and fills the rest with plain words.
* Where a `DedupSortedIter` tests a tag before it drops the peeked row, the constant shows which field of the row offers
  the niche. A 16-byte key with a word-sized two-value tag (`Either`) comes from such a test.

## Checks

The comparison is that of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md): calls go to FDE starts or to the
import the source names, one source symbol goes to one place inside a body, and private constants are compared by content
or by panic location. Bodies with fewer than 48 bytes outside relocation fields are not used.

## Limits

* Callee bodies are not compared. A destination is checked as an FDE start that one source symbol reaches consistently.
* Types are layout stand-ins. A match fixes sizes, heap fields and niches, not the names of the types. Several row types
  can share one body; the records name one that compiles to it.
* Relocation fields are resolved against the node, not placed by a link of this probe.

This packet closes no gate.

## Reproduction

```sh
p=research/work-items/RE-002-node115-alloc-p03-row-layouts
python3 -B $p/rebuild.py --build "$(mktemp -d)"
python3 -B $p/rebuild.py
python3 -B $p/register.py
python3 -B -m unittest tests.test_node115_alloc_p03_row_layouts
```

The first command compiles the probe offline from vendored crates and fails if a stored body changes. Nothing is executed.
`--build DIR --write --discover` repeats the search over FDEs that other packets do not register. `refresh.py` rewrites
the log, the table and the manifest.
