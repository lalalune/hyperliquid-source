# RE-004-i3908-assets-rmp-serializers-wave3

Clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, zero external Cargo dependencies) reconstruction of **22 previously uncompared first-party Node #115 `assets` (`#3908`) `rmp_serde` `SerializeStruct` FDEs (`+11,781 B`)** across 9 struct families at **0 non-relocation byte diffs**.

- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component / Issue:** `assets` (`#3908`).
- **Compiler & flags:** `rustc 1.95.0 --edition=2021 --crate-type=lib --crate-name=assets_rmp_w3 -C opt-level=3 -C overflow-checks=true -C codegen-units=1 --emit=obj`.

## Reconstructed Families (22 FDEs, 11,781 B, 0 Non-Relocation Diffs)

| Family | Symbol(s) | Node #115 VAs | Size | Total |
|---|---|---|---:|---:|
| `PerpMeta` | `ser_perp_meta_734_{named,cmp0}` | `0x2923f90`, `0x3c405f0`, `0x5a268c0` | 734 B × 3 | 2,202 B |
| `SpotGenesis` | `ser_spot_genesis_760_{named,cmp0}` | `0x2758bb0`, `0x3bfdf80`, `0x4d77b00` | 760 B × 3 | 2,280 B |
| `PerpFundingConfig` | `ser_perp_funding_cfg_987` | `0x276b430`, `0x5b00700` | 987 B × 2 | 1,974 B |
| `PerpAssetInfo` | `ser_perp_asset_info_459` | `0x2d3b6c0`, `0x44a5da0`, `0x537f8a0` | 459 B × 3 | 1,377 B |
| `PerpAssetInfoWithOraclePx` | `ser_perp_asset_info_oracle_522` | `0x46af5c0`, `0x53a7140` | 522 B × 2 | 1,044 B |
| `TokenSpec` | `ser_token_spec_340` | `0x2927600`, `0x3c453f0`, `0x5a297f0` | 340 B × 3 | 1,020 B |
| `SpotInfo` | `ser_spot_info_325` | `0x2925e40`, `0x3c43780`, `0x5a27f30` | 325 B × 3 | 975 B |
| `MarginTier` | `ser_margin_tier_316` | `0x28979c0`, `0x535fbc0` | 316 B × 2 | 632 B |
| `MarginTierSerde` | `ser_margin_tier_serde_277` | `0x469c700` | 277 B × 1 | 277 B |

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-004-i3908-assets-rmp-serializers-wave3/verify.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest tests/test_assets_i3908_rmp_serializers_wave3_115.py -v
```
