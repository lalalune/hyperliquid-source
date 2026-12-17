# RE-007 node #115: risk MarginTierSerde and MarginTable serde wave 2 (12 FDEs, +7,174 B)

- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Task:** `risk` (GitHub Issue `#3916`, `RE-007`)
- **Crate:** `src/node115-risk-margin-table-serde` (`#![forbid(unsafe_code)]` in `src/lib.rs`, minimal zero-dependency jemalloc-ABI `GlobalAlloc` adapter in `src/jem_shim.rs`, `0` `crates.io` registry dependencies)

## Summary

Matches **12 previously unregistered first-party `risk` `.eh_frame` FDE windows (`+7,174 B` total, `6,481 B` raw-equal, `6,414/6,414 B` non-relocation equal, `0` non-relocation byte diffs, `0` extent mismatches, `190` verified relocations, `36/36` negative corruption controls rejected, `2×` clean empty-`CARGO_HOME` deterministic offline rebuilds)**:

| Window | Size | Role | Relocs |
|---|---:|---|---:|
| `0x274e5a0..0x274e8f2` | 850 B | `MarginTable::serialize` (`rmp-serde &mut W`, copy 1) | 25 |
| `0x274edf0..0x274f1f3` | 1,027 B | `MarginTable::serialize` (`serde_json`, copy 1) | 32 |
| `0x274f200..0x274f29c` | 156 B | `MarginTable::deserialize` (`rmp-serde U8Deserializer`, copy 1) | 5 |
| `0x274f300..0x274f5b2` | 690 B | `MarginTierSerde::serialize` (`rmp-serde Vec<u8>`, copy 1) | 11 |
| `0x274f5c0..0x274f71a` | 346 B | `MarginTierSerde::serialize` (`rmp-serde &mut W`, copy 1) | 11 |
| `0x38b5970..0x38b5d73` | 1,027 B | `MarginTable::serialize` (`serde_json`, copy 2) | 32 |
| `0x38b5d80..0x38b60d2` | 850 B | `MarginTable::serialize` (`rmp-serde &mut W`, copy 2) | 25 |
| `0x38b65d0..0x38b666c` | 156 B | `MarginTable::deserialize` (`rmp-serde U8Deserializer`, copy 2) | 5 |
| `0x38b66d0..0x38b6982` | 690 B | `MarginTierSerde::serialize` (`rmp-serde Vec<u8>`, copy 2) | 11 |
| `0x38b6bc0..0x38b6d1a` | 346 B | `MarginTierSerde::serialize` (`rmp-serde &mut W`, copy 2) | 11 |
| `0x4d72350..0x4d724aa` | 346 B | `MarginTierSerde::serialize` (`rmp-serde &mut W`, copy 3) | 11 |
| `0x4d724b0..0x4d72762` | 690 B | `MarginTierSerde::serialize` (`rmp-serde Vec<u8>`, copy 3) | 11 |

## Observations

- `MarginTable` uses `#[serde(from = "MarginTableSerde", into = "MarginTableSerde")]` over `L1Map<u64, MarginTier>` (hybrid `VecDeque<(u64, MarginTier)>` / `BTreeMap<u64, MarginTier>`). Serialization clones `self`, converts into `MarginTableSerde` (`description`, `margin_tiers`, `collateral_token`), and delegates to `MarginTableSerde::serialize`.
- `MarginTierSerde` serializes `"lower_bound"`, `"max_leverage"` (`NonZeroU8`), and `"maintenance_deduction"` with late-loaded field reads across `rmp::encode::write_str` calls (`rmp 0.8.14` + `rmp-serde 1.3.0`).
- `0x274f200` and `0x38b65d0` are `<MarginTable as Deserialize>::deserialize` monomorphized over `serde_core::de::value::U8Deserializer<rmp_serde::decode::Error>`, formatting `invalid type: integer ..., expected struct MarginTableSerde` via `rmp_serde::decode::Error::custom`.

## Verification

- `python3 research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/verify.py --rebuild --self-test`
- `CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml`
- `python3 -m unittest tests.test_risk_margin_table_serde_wave2_115 -v`
- `python3 tools/byte_window_overlaps.py && make catalogue && make verify`
