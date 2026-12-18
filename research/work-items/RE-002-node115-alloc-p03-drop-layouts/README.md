# RE-002 node #115: element layouts read from drop code

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc) in four builds that differ only in the
codegen-unit count (16, 2, 4 and 6; rebuild.py BUILDS), emits functions that
equal complete `.eh_frame` FDEs of the node with no registered window at discovery. Every byte outside the relocation
fields and every exception table is equal. [records.json](records.json) has each comparison; [offline.log](offline.log)
has the commands and their output. Every function name in the records starts with the build that emitted it, for
example `full-2:`.

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `DedupSortedIter::next` | 3 | 3 | 1,940 | 1,928 |
| rust-alloc | `vec::IntoIter::drop` | 5 | 7 | 1,641 | 1,497 |
| rust-alloc | `VecDeque::drop` | 3 | 5 | 1,113 | 1,057 |
| rust-alloc | `BTreeMap::from_iter` | 1 | 2 | 862 | 766 |
| rust-alloc | `BTreeMap::drop` | 2 | 4 | 858 | 802 |
| rust-alloc | `Vec::from_iter` | 1 | 1 | 842 | 806 |
| rust-alloc | `BTreeMap::insert` | 2 | 2 | 638 | 622 |
| rust-alloc | `VecDeque::partition_point` | 1 | 2 | 500 | 500 |
| rust-alloc | `Vec::drop` | 1 | 1 | 324 | 304 |
| rust-alloc | `BTreeMap::bulk_build_from_sorted_iter` | 1 | 1 | 277 | 257 |
| rust-alloc | `VecDeque::remove` | 1 | 1 | 259 | 247 |
| rust-alloc | `BTreeMap::drop_key_val` | 1 | 1 | 149 | 125 |
| rust-core | `sort` | 1 | 1 | 2,206 | 2,162 |
| rust-core | `quicksort` | 1 | 1 | 1,910 | 1,842 |
| rust-core | `drop_in_place of row` | 1 | 5 | 865 | 785 |
| rust-core | `drop_in_place of DedupSortedIter` | 3 | 3 | 410 | 350 |
| rust-core | `drop_in_place of VecDeque::Dropper` | 1 | 1 | 308 | 288 |
| rust-core | `drop_in_place of Option` | 1 | 1 | 187 | 179 |
| Total | | 30 | 42 | 15,289 | 14,517 |
<!-- /table -->

All windows are dependency code (`rust-alloc`, `rust-core`) and no first-party credit. Most windows are on the
`rust-alloc-p03` part list; the others (copies of the same drop glue, `DedupSortedIter` code, a `BTreeMap::from_iter`
copy, a stable sort and an `Option` drop) came out of the same build and are registered here because the build
reproduces them exactly.

## How the layouts were found

Each element type is read from the drop code of one node function, then declared as a stand-in with the same sizes,
heap fields, niches and drop order:

* `vec::IntoIter::drop` and `VecDeque::drop` divide by the element size (a multiply by its inverse) and free each
  buffer at a fixed offset with its own element size; a call to an out-of-line drop marks a field whose glue is not inlined.
* A one-byte tag tested against 0x10, 0x13 and 0x20 with strings at +8 and +0x20 is an enum of more than 33 values
  (`Act`); a byte field right after the tag keeps the tag one byte wide. The key in front of it is 32 bytes of
  alignment 1: with `[u64; 4]` the same enum compiles to other address arithmetic.
* A 72-byte value (`Named`: a string, a list of strings and an optional string, dropped in that order with the
  optional string last in memory) is shared by `VecDeque`, `BTreeMap` and `DedupSortedIter` code; its drop glue is
  five of the windows.
* A B-tree node offset of the values array (`8 + 11 * key size`) gives the key size of `BTreeMap::drop` and of
  `Handle::drop_key_val`.
* Key orders come from inlined searches. One set key is a float and an address: the float is ordered by its bits
  (negative values inverted, others with the sign bit set, then an unsigned compare; `Px`), the address by `memcmp`.
  Another set key is a word tag with two values and five words (`Tagged5`); its sorted-input constructor
  `bulk_build_from_sorted_iter` tests the peeked row against tag value 3.
* A 32-byte value with a vector or a map (`Listed`) needs a second word in the vector variant, which moves the map
  behind the niche word; the map drop is inlined into the `DedupSortedIter` drop only when the map has a second
  consumer (shared finding on map drop inlining).
* A 64-byte enum with a one-byte tag of 16 values (`Value`) keeps its drop glue out of line when it has drop users of
  its own; then the 304-byte row drop is inlined into the `IntoIter` loop as in the node.
* A 408-byte row (`Three<[u64; 4], Vec<[u64; 4]>, Large<22>>`) needs a field whose drop can unwind: with only vectors
  the IntoIter drop has no cleanup path and is shorter.

## Negative result

`0x2824070` (236 bytes, `vec::IntoIter::drop` of an 88-byte enum) is not matched. The node tests the inner string
capacity with `js`/`je` (capacity not positive); `Option<String>` gives `cmp`/`je` against the niche and
`Option<Option<String>>` gives `cmp`/`jl`. The payload type is still unknown. These
observations and those on `[u64; 4]` and on vector-only rows above come from exploration builds that this packet does
not store; they are leads, not evidence.

## Limits

* Callee bodies are not compared. A destination is checked as an FDE start that one source symbol reaches consistently.
* Types are layout stand-ins. A match fixes sizes, heap fields, niches and drop order, not the names of the types.
  Several element types can share one body; the records name one that compiles to it.
* Relocation fields are resolved against the node, not placed by a link of this probe.
* The codegen-unit counts are a property of these builds, not a claim about how the node was built. The unit split
  decides which single-caller helpers are inlined; each extra build adds equal functions.

This packet closes no gate.

## Reproduction

```sh
p=research/work-items/RE-002-node115-alloc-p03-drop-layouts
python3 -B $p/rebuild.py --build "$(mktemp -d)"
python3 -B $p/rebuild.py
python3 -B $p/register.py
python3 -B -m unittest tests.test_node115_alloc_p03_drop_layouts
```

The first command compiles the probe offline from vendored crates and fails if a stored body changes. Nothing is executed.
`--build DIR --write --discover` repeats the search over FDEs that other packets do not register. `refresh.py` rewrites
the log, the table and the manifest.
