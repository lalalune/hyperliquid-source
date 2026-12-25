# RE-004 #3908: insert of a custom margin table

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x3c42880..0x3c43141` be rebuilt from independent Rust?
[RE-007-node115-margin-table-registration](../RE-007-node115-margin-table-registration/README.md) read its behaviour and
compared no code. No gate changes.

## Result

2,241 B with no difference outside relocation fields (2,115 B raw-equal). All 33 relocation fields refer to the expected
destination, including nine map functions and two copies of the drop of a table, all with windows in other packets.

## Observed

- `0x3c42880(out, meta, table)` works on the map at `meta + 0x30`, with a `u32` key and a 64-byte table.
- More than 99 tables give tag 0x17b. An empty map, a last id of `u32::MAX` and a next id of 50 or less give 0x16d. On
  each of these the table is dropped.
- Otherwise the table is stored under the last id plus one. A tree of fewer than 32 tables first becomes a ring, and a
  ring of 64 becomes a tree. A replaced table is dropped.
- It then forces the static at `0x64f01c0` and returns 0x1a2, without the id.

## What closed the gap

- The last id is read with a `match` on `last_key_value`, and the increment is `checked_add` with a guard on the result.
  `wrapping_add` gives the same values, but another branch on 50 and other spills after the ring is collected.
- `VacantEntry::insert_entry` joins its two arms as a pair of options. With a plain two-arm match the value is copied one
  time less, or the index check is not shared. RE-001-node115-l1map-priority-insert needed the same form.
- The harness has other users of the two maps, so the collection functions have more than one caller and stay calls.

## Inferred or unknown

All names are inferences. So is `checked_add`: the node shows one test for 50 or less, which also covers an overflow. The
error enum is a layout stand-in. The value of the forced static, and why it is forced here, are not known; its initial
state and function pointer are checked. Exception tables are not compared.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-margin-table-insert/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-margin-table-insert/census.py --verify
python3 -m unittest tests.test_assets_i3908_margin_table_insert_115
```

[offline.log](offline.log) is the replay output. The build uses only the standard library. The test flips one bit outside
and inside the relocation fields as negative controls. The captured node was only read, never executed. MIT.
