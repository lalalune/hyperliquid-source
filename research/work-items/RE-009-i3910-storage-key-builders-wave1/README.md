# RE-009-i3910-storage-key-builders-wave1

Deterministic zero-dependency `rustc 1.95.0` clean-room `.text` byte-match packet for 6 previously unregistered first-party Linux x86-64 node `#115` `storage` `.eh_frame` FDEs (`+1,127 B`, `0` non-relocation differences, `0` external crates).

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032 B`)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Matched Node `#115` `.eh_frame` FDEs

| Window ID | Start | End | Size | Relocs | Unmasked Diffs | Description |
|---|---:|---:|---:|---:|---:|---|
| `node115-fp-i3910-storage-prefix-h256-empty-57c4870` | `0x57c4870` | `0x57c48e9` | `121 B` | `5` | `0` | `prefix_h256_empty` key builder |
| `node115-fp-i3910-storage-prefix-u64-be-57c48f0` | `0x57c48f0` | `0x57c49e4` | `244 B` | `11` | `0` | `prefix_u64_be` key builder |
| `node115-fp-i3910-storage-btreemap-intoiter-drop-2480b30` | `0x2480b30` | `0x2480bf2` | `194 B` | `7` | `0` | `drop_in_place<btree_map::IntoIter<String, Val72>>` (CGU 1) |
| `node115-fp-i3910-storage-btreemap-intoiter-drop-24832e0` | `0x24832e0` | `0x24833a2` | `194 B` | `7` | `0` | `drop_in_place<btree_map::IntoIter<String, Val72>>` (CGU 2) |
| `node115-fp-i3910-storage-trio-or-pair-drop-22f9a90` | `0x22f9a90` | `0x22f9b4b` | `187 B` | `10` | `0` | `drop_in_place<TrioOrPair>` (CGU 1) |
| `node115-fp-i3910-storage-trio-or-pair-drop-22fa360` | `0x22fa360` | `0x22fa41b` | `187 B` | `10` | `0` | `drop_in_place<TrioOrPair>` (CGU 2) |

## Verification

```bash
python3 research/work-items/RE-009-i3910-storage-key-builders-wave1/rebuild.py --rebuild --double-build --self-test
python3 -m unittest tests/test_storage_key_builders_wave1_115.py
```
