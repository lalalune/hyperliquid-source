# RE-009-i3923-abci-rmp-serde-wave12

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue**: `abci` (GitHub Issue `#3923`)
- **Scope**: 31 previously unregistered strictly-`abci` 3rd-writer `rmp_serde::encode::Compound::serialize_field` FDEs (**+8,014 B**, **7,550 B** = **94.21%** raw-equal, **144** ELF relocations, **0 non-relocation diffs**, **0 extent mismatches**, **26 unique compiled templates**).
- **Zero crates.io registry dependencies**: `abci_rmp_harness/Cargo.toml` patches all 12 transitive dependencies (`rmp-serde 1.3.0`, `rmp 0.8.15`, `serde 1.0.229`, `serde_core 1.0.229`, `serde_derive 1.0.229`, `byteorder 1.5.0`, `num-traits 0.2.19`, `autocfg 1.5.1`, `proc-macro2 1.0.107`, `quote 1.0.47`, `syn 3.0.10`, `unicode-ident 1.0.27`) directly to `src/node-runtime/vendor/` (`0` `registry+` lines in `Cargo.lock`). Rebuilt and tested offline (`--offline --locked`) under an empty `CARGO_HOME` with `#![forbid(unsafe_code)]`.
- **Toolchain**: `rustc 1.95.0` (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`, `-C save-temps`).

## Summary Metrics

| Metric | Value |
| --- | --- |
| Exact `.eh_frame` FDE windows | 31 |
| Unique compiled templates | 26 |
| Total matched `.text` bytes | 8014 |
| Raw-equal bytes | 7550 (94.21%) |
| Relocation-masked bytes | 576 (144 relocations) |
| Non-relocation diffs | 0 |
| `bodies.bin` SHA-256 | `b4d8112574dc05fcc27de0aaceb897b708b1bbb49abec1280dd5971477be0bfa` |

## Ownership & Provenance

All 31 FDEs were checked against the full merged window registry (`research/byte-windows.json` + `research/byte-windows/*.json`) with zero overlaps and against `.text` call-site cross-references to confirm strict `abci` ownership (callees of `abci` `Exchange` 3rd-writer `0x3c13960`, `abci` `CStaking` `0x3d30d90`, `abci` `Msc12` `0x3d2f090`, `abci` `Msc7` `0x3d30050`, and `abci` `0x5480950`/`0x5481900` for CGU2 `0x5676020`).

## Matched Windows

| Start VA | End VA | Size | Raw-eq | Relocs | Diffs | Label |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x3d30d90` | `0x3d3144e` | 1726 | 1566 | 52 | 0 | abci Compound::serialize_field::<CStaking> (c_staking, 26 fields, inline L1Map stride 0x70) (0x3d30d90) |
| `0x3d2e6a0` | `0x3d2e7ed` | 333 | 317 | 5 | 0 | abci Compound::serialize_field::<Option<OptU64>> (const key len 20) (0x3d2e6a0) |
| `0x3d2ff00` | `0x3d3004d` | 333 | 317 | 5 | 0 | abci Compound::serialize_field::<Option<OptU64>> (const key len 23) (0x3d2ff00) |
| `0x3d322a0` | `0x3d323ed` | 333 | 317 | 5 | 0 | abci Compound::serialize_field::<Option<OptU64>> (const key len 12) (0x3d322a0) |
| `0x3d34f10` | `0x3d35040` | 304 | 291 | 4 | 0 | abci Compound::serialize_field::<Option<NicheU32Eq2>> (dynamic key) (0x3d34f10) |
| `0x3d2e920` | `0x3d2ea4a` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 48, const key len 3) (0x3d2e920) |
| `0x3d33870` | `0x3d3399a` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 48, const key len 20) (0x3d33870) |
| `0x3d34340` | `0x3d3446a` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 48, const key len 3, copy 2) (0x3d34340) |
| `0x3d36540` | `0x3d3666a` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 48, const key len 24) (0x3d36540) |
| `0x3d36a40` | `0x3d36b6a` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 48, const key len 32) (0x3d36a40) |
| `0x3d36f80` | `0x3d370aa` | 298 | 288 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 80, const key len 20) (0x3d36f80) |
| `0x3d2f750` | `0x3d2f877` | 295 | 285 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 208, const key len 3) (0x3d2f750) |
| `0x3d35d60` | `0x3d35e87` | 295 | 285 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 168, const key len 3) (0x3d35d60) |
| `0x3d2ebe0` | `0x3d2ecfe` | 286 | 276 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 56, const key len 17) (0x3d2ebe0) |
| `0x3d2eeb0` | `0x3d2efce` | 286 | 276 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 56, const key len 3) (0x3d2eeb0) |
| `0x5676020` | `0x567613e` | 286 | 275 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 56, const key len 17, CGU2 abci caller) (0x5676020) |
| `0x3d33220` | `0x3d33338` | 280 | 270 | 3 | 0 | abci Compound::serialize_field::<L1Map> (stride 32, const key len 3, Msc7 uts) (0x3d33220) |
| `0x3d33060` | `0x3d330f1` | 145 | 135 | 3 | 0 | abci Compound::serialize_field::<U64Wrap> (const key len 25) (0x3d33060) |
| `0x3d33bc0` | `0x3d33c51` | 145 | 135 | 3 | 0 | abci Compound::serialize_field::<U64Wrap> (const key len 20) (0x3d33bc0) |
| `0x3d34830` | `0x3d348c1` | 145 | 135 | 3 | 0 | abci Compound::serialize_field::<U64Wrap> (const key len 3) (0x3d34830) |
| `0x3d2ed00` | `0x3d2ed8a` | 138 | 132 | 2 | 0 | abci Compound::serialize_field::<U64K22> (fixed key len 22) (0x3d2ed00) |
| `0x3d2efd0` | `0x3d2f02c` | 92 | 82 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 3, copy 1) (0x3d2efd0) |
| `0x3d316f0` | `0x3d3174c` | 92 | 81 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 3, copy 2) (0x3d316f0) |
| `0x3d32ba0` | `0x3d32bfc` | 92 | 82 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 7) (0x3d32ba0) |
| `0x3d33000` | `0x3d3305c` | 92 | 82 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 19) (0x3d33000) |
| `0x3d331c0` | `0x3d3321c` | 92 | 81 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 21) (0x3d331c0) |
| `0x3d36910` | `0x3d3696c` | 92 | 82 | 3 | 0 | abci Compound::serialize_field::<Ref> (const key len 9) (0x3d36910) |
| `0x3d342e0` | `0x3d34336` | 86 | 80 | 2 | 0 | abci Compound::serialize_field::<RefDyn> (dynamic key, copy 1) (0x3d342e0) |
| `0x3d35370` | `0x3d353c6` | 86 | 80 | 2 | 0 | abci Compound::serialize_field::<RefDyn> (dynamic key, copy 2) (0x3d35370) |
| `0x3d35e90` | `0x3d35ee6` | 86 | 80 | 2 | 0 | abci Compound::serialize_field::<VecDyn> (dynamic key, copy 1) (0x3d35e90) |
| `0x3d375a0` | `0x3d375f6` | 86 | 80 | 2 | 0 | abci Compound::serialize_field::<VecDyn> (dynamic key, copy 2) (0x3d375a0) |

## Verification

```bash
python3 research/work-items/RE-009-i3923-abci-rmp-serde-wave12/verify.py --self-test --rebuild
python3 -m unittest tests.test_abci_i3923_rmp_serde_wave12_115
```
