# RE-007-i3920-dex-registry-hip3-subdeployer-wave3

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `dex-registry` (`#3920`)
- **Source:** `hip3_subdeployer_harness/` (`#![forbid(unsafe_code)]`, offline `--locked` 18-crate graph: `serde = "=1.0.228"`, `rmp-serde = "=1.3.0"`, `rmp = "=0.8.15"`, `tikv-jemallocator = "=0.6.0"`, `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C target-cpu=x86-64 -C save-temps"`)

## Reconstructed First-Party `dex-registry` `Hip3SubDeployerActionVariant` FDEs (`9` FDEs, `4,980 B`, `0` non-relocation byte diffs)

| Family | Shape | Node #115 VAs | Count | Bytes | Grounding |
|---|---|---|---:|---:|---|
| `Hip3SubDeployerActionVariant::serialize::<ContentSerializer>` | `ser_content_1134` | `0x2bc71a0`, `0x44a48f0`, `0x54a1340` | 3 | 3,402 | Direct `.rodata` references to `"Hip3SubDeployerActionVariant"`, `"Hip3StarSubDeployerVariant"`, `"hip3Star"`, and all 15 camelCase action variants (`registerAsset`..`setFundingClamps`) |
| `<Hip3SubDeployerActionVariant as Deserialize>` unit-variant arm | `de_unit_290` | `0x2b976e0`, `0x444ac40`, `0x546eac0` | 3 | 870 | Directly called beside `Hip3SubDeployerActionVariant::visit_enum` (`0x17b341d` / `0x2f38903` / `0x4788e0d`) in all 3 CGUs |
| `<Hip3SubDeployerActionVariant as Deserialize>::__FieldVisitor::visit_u64` | `de_field_u64_236` | `0x2ba5fe0`, `0x444fd10`, `0x5472000` | 3 | 708 | Directly co-located and called alongside `Hip3SubDeployerActionVariant` string visitors (`setFundingClamps`, `OpenInterestCaps`, `migrateDexQuoteToken`, `insertMarginTable`) in all 3 CGUs |

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-007-i3920-dex-registry-hip3-subdeployer-wave3/verify.py --rebuild`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_dex_registry_i3920_hip3_subdeployer_wave3_115.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B tools/verify_packets.py`
