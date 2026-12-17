# RE-009-i3910-storage-snapshot-drops-wave2

Deterministic zero-dependency `rustc 1.95.0` clean-room `.text` byte-match packet for 4 previously unregistered first-party Linux x86-64 node `#115` `storage` `.eh_frame` FDEs (`+2,305 B`, `0` non-relocation differences, `0` external crates).

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032 B`)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Matched Node `#115` `.eh_frame` FDEs

| Window ID | Start | End | Size | Relocs | Unmasked Diffs | Description |
|---|---:|---:|---:|---:|---:|---|
| `node115-fp-i3910-storage-snapshot-trio-drop-208-24a9b70` | `0x24a9b70` | `0x24a9f28` | `952 B` | `26` | `0` | `drop_in_place<Swap208>` (stride 208) |
| `node115-fp-i3910-storage-snapshot-trio-drop-200-24aa210` | `0x24aa210` | `0x24aa5c8` | `952 B` | `26` | `0` | `drop_in_place<Swap200>` (stride 200) |
| `node115-fp-i3910-storage-snapshot-node168-drop-230af10` | `0x230af10` | `0x230b039` | `297 B` | `9` | `0` | `drop_in_place<Node168>` recursive tree node |
| `node115-fp-i3910-storage-missing-field-err-4e342b0` | `0x4e342b0` | `0x4e34318` | `104 B` | `3` | `0` | `missing_field_err` formatter wrapper |

## Verification

```bash
python3 research/work-items/RE-009-i3910-storage-snapshot-drops-wave2/rebuild.py --rebuild --double-build --self-test
python3 -m unittest tests/test_storage_snapshot_drops_wave2_115.py
```
