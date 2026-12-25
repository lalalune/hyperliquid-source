# RE-007 Node #115 `risk` Batch 1: `Position` MessagePack Serializers & `Position::merge`

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
License: MIT. Pure offline clean-room Rust (`#![forbid(unsafe_code)]`, `rustc 1.95.0`).
No captured binary is executed; target bytes are read statically for comparison only.

## Matched Complete `.eh_frame` FDEs

| Window ID | Extent | Bytes | Raw Equal | Fixed Equal | Relocations | Semantics |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-agy-risk-position-rmp-vec-448a480` | `0x448a480..0x448aa2b` | 1,451 | 1,343/1,451 | 1,343/1,343 | 27 | `<Position as Serialize>::serialize` (`rmp_serde::Serializer<Vec<u8>>`, inlined `CumFunding` & `write_str`) |
| `node115-agy-risk-position-rmp-ref-448aa30` | `0x448aa30..0x448ae1a` | 1,002 | 894/1,002 | 894/894 | 27 | `<Position as Serialize>::serialize` (`rmp_serde::Serializer<&mut Vec<u8>>`, inlined `CumFunding`, out-of-line `write_str`) |
| `node115-agy-risk-position-merge-448b9d0` | `0x448b9d0..0x448bc2c` | 604 | 558/604 | 556/556 | 12 | `Position::merge` (saturating `entry_ntl`, `szi`, `cum_funding` merge + weighted average price recomputation + GOT overflow reporting) |

Total: **3 complete FDEs, 3,057 bytes, 2,795/3,057 raw-equal, 2,793/2,793 fixed-equal (0 non-relocation diffs), 66 relocations**.

## Rebuild & Verification

```sh
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-agy-risk-position-b1/crate/Cargo.toml
python3 -B research/work-items/RE-007-node115-agy-risk-position-b1/verify.py --rebuild
python3 -B research/work-items/RE-007-node115-agy-risk-position-b1/verify.py --check
(cd research/work-items/RE-007-node115-agy-risk-position-b1 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_risk_position_b1_115 -v
```
