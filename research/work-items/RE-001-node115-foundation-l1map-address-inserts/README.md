# RE-001 #3906 · Three L1Map inserts with 20-byte keys

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No gate change.

## Result

Three complete .eh_frame FDEs, 4,251 bytes, are new windows. Each equals a rustc 1.95.0 ThinLTO
`L1Map::insert` outside its 14 relocation fields. Two clean builds per layout give identical bodies.

| #115 FDE | Bytes | Raw equal | Equal outside fields | Value layout (stand-in) |
| --- | ---: | ---: | ---: | --- |
| 0x4dd4f80–0x4dd5557 | 1,495 | 1,446 | 1,439/1,439 | `[u64; 9]` |
| 0x4dda030–0x4dda626 | 1,526 | 1,477 | 1,470/1,470 | `Pair<Option<u64>, [u64; 11]>` |
| 0x4ddab60–0x4ddb02e | 1,230 | 1,181 | 1,174/1,174 | `Option<NonZeroU64>` |

The key is 20 bytes in all three. The map is the unchanged MIT module of
[RE-001-node115-foundation-l1map-insert-inlined](../RE-001-node115-foundation-l1map-insert-inlined/),
instantiated by [rows.rs](rows.rs) as in [RE-001-node115-l1map-keyed-inserts](../RE-001-node115-l1map-keyed-inserts/).

## Observations

- Every call field lands on a registered helper of the expected kind, listed per field in
  [offline.log](offline.log): the tree-to-vector and deque-to-tree `from_iter`, `dying_next`,
  `VecDeque::binary_search_by`, `VecDeque::insert_mut` and `btree_map::VacantEntry::insert_entry`.
  memcmp (GOT 0x64dfb50) compares the keys. The bounds failure uses 0x9171a2 and the Location at 0x649cc08
  (`base/src/l1_map/entry.rs` line 64 column 17).
- The value layouts come from the row types of those registered `from_iter` and `binary_search_by`
  windows (RE-001-node115-alt-l1map-library, RE-001-node115-alt-l1map-rows). They now also fit the
  enclosing insert.
- [select.py](select.py) checks each relocated operand with `operand_check` of
  RE-008-alt-state-decoders/census.py, and rejects a shortened body and a one-bit flip at every unmasked byte.

## Inferences and unknowns

- The types are layout witnesses. The original key type (a 20-byte address is likely) and value types,
  their names and the callers are not established here.
- 0x4dd8960 (1,361 bytes, 20-byte key, 36-byte value with a bool niche at +12) is not matched. The
  control in select.py gives 1,347 bytes with the witness of RE-001-node115-foundation-map-transitions.
  The insert_direct form of RE-001-node115-foundation-l1map-insert-wave4 gives 1,361 bytes but differs in the
  20-byte key copy. All tried variants are in the exploration section of the log.
- Helpers, data, unwind placement and whole-ELF identity remain open.

## Evidence

- Change types: non-ui
- Proof of change: [census.json](census.json) and [bodies.bin](bodies.bin), 3 windows in
  research/byte-windows/fp-foundation.json, ids `node115-foundation-l1map-address-inserts-*`.
- Test results: [test_l1map_address_inserts_115.py](../../../tests/test_l1map_address_inserts_115.py) and the
  rows.rs unit tests (3 per layout) in the log.
- Runtime logs: [offline.log](offline.log).

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-l1map-address-inserts
python3 -B "$p/select.py" work/l1map-address-inserts
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 -B -m unittest tests/test_l1map_address_inserts_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

select.py fails unless the fresh census.json and bodies.bin equal the committed files. New code is MIT.
