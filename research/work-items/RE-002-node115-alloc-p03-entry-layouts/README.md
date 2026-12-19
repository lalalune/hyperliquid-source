# RE-002 node #115: map rows read from VacantEntry::insert_entry code

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS),
emits four functions that equal complete `.eh_frame` FDEs of the node with no registered window at discovery. Every
byte outside the relocation fields and every exception table is equal. [records.json](records.json) has each
comparison; [offline.log](offline.log) has the commands and their output. Every function name in the records starts
with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `BTreeMap::insert_recursing` | 1 | 1 | 3,742 | 3,562 |
| rust-alloc | `BTreeMap::insert_entry` | 3 | 3 | 1,156 | 1,040 |
| Total | | 4 | 4 | 4,898 | 4,602 |
<!-- /table -->

All windows are dependency code (`rust-alloc`) and no first-party credit. All four are on the `rust-alloc-p03`
part list. Relocation fields are masked in the comparison and resolved for consistency by the shared checker of
RE-001-node115-alt-l1map-ops; callee bodies are not compared.

## How the rows were found

Observed in the node `VacantEntry::insert_entry` bodies: the key is stored into the leaf at `len * size_of::<K>()`
and the value is copied into the value array with its size as the stride; the value drop called on the cleanup path
gives the owned fields. The probe then declares one `BTreeMap<K, V>` per row (src/lib.rs) and calls `insert` from
two functions whose addresses are taken so that `insert_entry` stays out of line.

| Window | Key | Value stand-in |
| --- | --- | --- |
| 0x26d7a10 | `u64` | `P3<[u64; 10], String, [u64; 3]>` |
| 0x370abb0 | `i64` | `P2<Option<Vec<[u64; 3]>>, u64>` |
| 0x3502010 | `i64` | `insert_recursing` for the 0x370abb0 row |
| 0x370fd70 | zero-sized | `P2<Vec<BTreeMap<u64, u64>>, [u64; 2]>` |

`P2`/`P3` are `repr(C)` tuples, so declaration order is memory order.

## Negative results

- The other rows in src/lib.rs did not match any free FDE. They stay in the probe because removing them changes the
  codegen-unit split; the four matches above were found with all of them present.
- Builds with 2, 3, 4, 6 and 8 codegen units (run 2026-12-18 on the same source) produced no further matches and
  were dropped from BUILDS.
- 0x3709690 (`insert_entry`, 427 bytes) is not matched: the node `VacantEntry` holds the 16-byte key at +0 and the
  dormant map reference at +0x10, while every 16-byte key tried (`[u64; 2]`, `[u8; 16]`, `u128`, `(u64, bool)`)
  puts the map reference first.

## Unknowns

- The key and value types are layout stand-ins. Which first-party maps hold these rows is not shown.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-entry-layouts/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_entry_layouts.py
```

The build is offline from vendored crates. Nothing is executed.
