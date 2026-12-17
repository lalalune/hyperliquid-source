# RE-002 node #115: row-layout library code under several codegen-unit splits

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 in eight builds that differ only in the codegen-unit count and
in one cargo feature, emits functions that equal complete `.eh_frame` FDEs of the node with no registered window at
discovery. Every byte outside the relocation fields and every exception table is equal.
[records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and their output.
Every function name in the records starts with the build that emitted it, for example `trees-6:`.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| foundation | `L1Map from_unique_rows` | 3 | 6 | 2,927 | 2,615 |
| foundation | `L1Map entry` | 1 | 1 | 959 | 919 |
| foundation | `L1Map remove` | 1 | 1 | 817 | 785 |
| rust-alloc | `BTreeMap::bulk_push` | 9 | 13 | 28,013 | 26,477 |
| rust-alloc | `VecDeque::drop` | 4 | 9 | 5,654 | 5,122 |
| rust-alloc | `BTreeMap::insert_recursing` | 1 | 1 | 3,952 | 3,724 |
| rust-alloc | `Vec::from_iter` | 5 | 5 | 3,195 | 2,907 |
| rust-alloc | `DedupSortedIter::next` | 2 | 4 | 2,524 | 2,440 |
| rust-alloc | `BTreeMap::split_off` | 1 | 1 | 1,684 | 1,588 |
| rust-alloc | `VecDeque::insert_mut` | 2 | 2 | 656 | 584 |
| rust-alloc | `Vec::drop` | 2 | 3 | 479 | 423 |
| rust-alloc | `BTreeMap::from_iter` | 1 | 1 | 397 | 349 |
| rust-alloc | `BTreeMap::insert_entry` | 1 | 1 | 388 | 344 |
| rust-alloc | `BTreeMap::get` | 1 | 1 | 202 | 198 |
| rust-core | `drop_in_place of VecDeque::Dropper` | 3 | 9 | 2,462 | 2,198 |
| rust-core | `drop_in_place of VecDeque` | 2 | 9 | 1,812 | 1,572 |
| rust-core | `drop_in_place of Vec` | 2 | 4 | 1,058 | 946 |
| rust-core | `drop_in_place of row` | 2 | 4 | 488 | 400 |
| rust-core | `insertion_sort_shift_left` | 1 | 1 | 288 | 276 |
| rust-core | `sort` | 1 | 1 | 199 | 191 |
| rust-core | `drop_in_place of DedupSortedIter` | 1 | 1 | 84 | 64 |
| Total | | 46 | 78 | 58,238 | 54,122 |
<!-- /table -->

Windows tagged `rust-alloc` and `rust-core` are dependency code and no first-party credit. `foundation` rows are the
constructor and the methods of the `L1Map` source that the
[bulk](../RE-001-node115-alt-l1map-bulk/README.md) and [rows](../RE-001-node115-alt-l1map-rows/README.md) packets hold.


## Why several builds

Several node copies of one library function differ in what is inlined into them: `bulk_push` with or without
`DedupSortedIter::next` and `bulk_steal_left`, map drop glue with or without the B-tree drop. rustc inlines a helper
with one caller when both land in one codegen unit, and the unit split depends on the unit count and on what else the
crate contains. `rebuild.py` lists the builds in `BUILDS`: the full probe (`full-N`) and a probe that keeps only the
tree constructors (`trees-N`, cargo feature `trees`), each with N codegen units. The unit counts of the crates that
hold this code in the node are not known; the builds were chosen because each adds equal functions.

The row types extend those of [RE-002-node115-alloc-p03-row-layouts](../RE-002-node115-alloc-p03-row-layouts/README.md)
with layouts read from more drop glue: a `(u64, bool)` key, a key with one signed 32-bit field, records whose drop glue
is too large to inline, and maps whose rows own two more maps.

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
* The codegen-unit counts are a property of these builds, not a claim about how the node was built.

This packet closes no gate.

## Reproduction

```sh
p=research/work-items/RE-002-node115-alloc-p03-unit-splits
python3 -B $p/rebuild.py --build "$(mktemp -d)"
python3 -B $p/rebuild.py
python3 -B $p/register.py
python3 -B -m unittest tests.test_node115_alloc_p03_unit_splits
```

The first command compiles the eight builds offline from vendored crates and fails if a stored body changes. Nothing is executed.
`--build DIR --write --discover` repeats the search over FDEs that other packets do not register. `refresh.py` rewrites
the log, the table and the manifest.
