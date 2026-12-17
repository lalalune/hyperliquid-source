# RE-004 (#3908): Node #115 `assets` `serde_json` `StrRead` `TokenInfo` Readers (Wave 2C)

- **Component:** `assets` (GitHub Issue `#3908`, RE-004)
- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope:** Reconstructs and verifies **2 previously unregistered first-party `assets` `#115` `.eh_frame` FDEs (`33,692 B` total, `31,869 B` raw-equal, `493` relocations, `0` non-relocation diffs, `0` extent mismatches, `0` `crates.io` registry entries)** for the 13-field `TokenInfo` struct (`first` `0x1ead490` `16,823 B` + `second` `0x4109400` `16,869 B`).
- **Key findings:**
  - `frozen_users` in `#115` `TokenInfo` is `Option<BTreeSet<User>>` (32 B, no `#[serde(default)]`), and `annotation` (`#[serde(default)] Option<Annotation>`) is the sole defaulted field.
  - Keeping `BTreeMap::IntoIter::deallocating_next_back` (`938 B`) and `drop_in_place::<Annotation>` (`189 B`) out of line reproduces `#115`'s exact `BTreeSet` hot/cold drop split and inlined `Option<Annotation>` niche check (`< 0x8000_0000_0000_0002`) with `0` non-reloc diffs across all `33,692 B`.

## Verified Windows

| Window ID | Mode | Struct | `#115` Range | Size (B) | Relocs | Non-Reloc Diffs |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `node115-i3908-assets-json-w2c-1ead490` | `first` | `TokenInfo` | `0x1ead490..0x1eb1647` | 16,823 | 246 | 0 |
| `node115-i3908-assets-json-w2c-4109400` | `second` | `TokenInfo` | `0x4109400..0x410d5e5` | 16,869 | 247 | 0 |

## Reproduce

```bash
python3 research/work-items/RE-004-i3908-assets-json-struct-readers-wave2c/verify.py --rebuild --self-test
python3 -m unittest -v tests/test_assets_i3908_json_struct_readers_wave2c_115.py
```
