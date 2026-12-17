# RE-004 (#3908): Node #115 `assets` `serde_json` `StrRead` `TokenGenesis` Readers (Wave 2B)

- **Component:** `assets` (GitHub Issue `#3908`, RE-004)
- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope:** Reconstructs and verifies **2 previously unregistered first-party `assets` `#115` `.eh_frame` FDEs (`13,925 B` total, `13,183 B` raw-equal, `195` relocations, `0` non-relocation diffs, `0` extent mismatches, `0` `crates.io` registry entries)** for `TokenGenesis` (`first` `0x1ebd300` `6,954 B` + `second` `0x40149d0` `6,971 B`).
- **Key finding:** Keeping `BTreeMap::IntoIter::deallocating_next_back` (`938 B`) out of line via multiple `IntoIter::drop` callers shrinks `BTreeMap::drop` to `139 B`, reproducing `#115`'s exact hot/cold inlining split across both `SmallMap<User, Wei>` / `SmallMap<Token, Wei>` and `BTreeSet<User>` fields (`0` non-reloc diffs across all `13,925 B`).

## Verified Windows

| Window ID | Mode | Struct | `#115` Range | Size (B) | Relocs | Non-Reloc Diffs |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `node115-i3908-assets-json-w2b-1ebd300` | `first` | `TokenGenesis` | `0x1ebd300..0x1ebee2a` | 6,954 | 97 | 0 |
| `node115-i3908-assets-json-w2b-40149d0` | `second` | `TokenGenesis` | `0x40149d0..0x401650b` | 6,971 | 98 | 0 |

## Reproduce

```bash
python3 research/work-items/RE-004-i3908-assets-json-struct-readers-wave2b/verify.py --rebuild --self-test
python3 -m unittest -v tests/test_assets_i3908_json_struct_readers_wave2b_115.py
```
