# RE-004 #3908 · First-Party `assets` `serde_json` Struct Decoders (Wave 2A)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `assets` (GitHub Issue `#3908`, RE-004).
- **Result:** Reconstructs **8 previously unregistered complete `#115` `.eh_frame` FDEs (`27,326 B` total, `27,481 B` non-reloc-equal, `27,612 B` raw-equal, `706` compiler relocations, `0` non-relocation byte diffs, `0` extent mismatches, `0` `crates.io` registry dependencies)** across both `#115` `serde_json::Deserializer<StrRead>` reader crates (`first` `0x1e..0x1f` and `second` `0x3f..0x41`).

## Matched FDEs

| Struct (area) | `#115` FDE range | Bytes | Relocs | Non-reloc diffs |
| --- | --- | ---: | ---: | ---: |
| `DeployerState` (first) | `0x1ecec00..0x1ed02d5` | 5,845 | 117 | 0 |
| `PerpMeta` (first) | `0x1effb60..0x1f0189d` | 7,485 | 146 | 0 |
| `MarginTableSerde` (first) | `0x1f14120..0x1f14f66` | 3,654 | 84 | 0 |
| `SpotInfo` (first) | `0x1f28660..0x1f28d8f` | 1,839 | 49 | 0 |
| `PerpAssetInfo` (first) | `0x1f63990..0x1f64648` | 3,256 | 93 | 0 |
| `PerpAssetInfo` (second) | `0x3fdff30..0x3fe0c3e` | 3,342 | 93 | 0 |
| `SpotInfo` (second) | `0x40726e0..0x4072e51` | 1,905 | 50 | 0 |

## Evidence

Change types: non-ui

Proof of change: Clean empty-`CARGO_HOME` `cargo +1.95.0 rustc --offline --locked --release` builds (`first` and `--features second`) using vendored `serde 1.0.229` and `serde_json 1.0.154` (`0` `crates.io` registry entries in `Cargo.lock`) emit byte-identical `.rcgu.o` bodies matching `bodies.bin` and `#115` across all `27,481` non-relocation bytes, with every `#115` expected struct string and key field-reader callee verified and `5/5` negative corruption controls rejected.

```bash
python3 research/work-items/RE-004-i3908-assets-json-struct-readers-wave2a/verify.py --self-test
python3 research/work-items/RE-004-i3908-assets-json-struct-readers-wave2a/verify.py --rebuild
python3 -m unittest -v tests/test_assets_i3908_json_struct_readers_wave2a_115.py
```

No gate changes (`identity` remains `false`).
