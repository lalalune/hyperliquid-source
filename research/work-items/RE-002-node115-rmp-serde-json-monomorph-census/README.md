# RE-002: Node #115 `rmp-serde` / `serde_json` / `serde_core` Monomorphization Census (Wave 13)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "foundation"`, zero first-party credit; unmodified crates.io `rmp = "=0.8.14"` `MIT`, `rmp-serde = "=1.3.0"` `MIT`, `serde = "=1.0.229"` / `serde_core = "=1.0.229"` `MIT OR Apache-2.0`, `serde_json = "=1.0.154"` `features = ["raw_value"]` `MIT OR Apache-2.0`, `tikv-jemallocator = "=0.6.0"` `MIT/Apache-2.0`)
- **Window prefix**: `node115-rmp-json-w13-`
- **Matched windows**: **1,588** complete `.eh_frame` `.text` FDEs = **+332,234 B** (**+0.39684%** of `.text`, **298,832 / 332,234 B = 89.95%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:rmp-serde`: **264** FDEs / **100,301 B**
  - `vendored-crates:serde_core`: **1,204** FDEs / **187,160 B**
  - `vendored-crates:serde_json`: **120** FDEs / **44,773 B**
- **Direct `.data.rel.ro` `Location`-proven**: **251** FDEs / **94,507 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **51,874 B** across **179** deduplicated compiled templates (`SHA-256 b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67`).

## Provenance Finding (`z_vendor/serde_json`)
Node #115 enables `serde_json` `raw_value` (`$serde_json::private::RawValue` present; `arbitrary_precision` and `preserve_order` absent). Pure `serde_json::de::{parse_number,parse_exponent,peek_invalid_type,ignore_integer}` and `serde_json::ser::Compound` match unmodified crates.io `serde_json 1.0.154` bit-for-bit after relocation masking, while node #115's vendored `z_vendor/serde_json/src/de.rs` `deserialize_any` (`1,729-1,809 B`) is ~200 B larger than upstream `1.0.154` (`1,407-1,546 B`), indicating a Hyperliquid-local `z_vendor/serde_json` patch.

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rmp_serde_json_monomorph_census_115 -v
```

Note (2026-12-11): after RE-009-ctx-encoder-115 merged, its `contexts.json` FDE disassembly contexts (0x4e0b920..0x4e0b9a5, 0x4e0dd00..0x4e0dd85) coincided with this packet's windows and were picked up by the broad peer-JSON scan in `load_occupied_intervals`. RE-009 requests no byte coverage and no packet with instruction-listing rows sources a `research/byte-windows.json` window, so `census.py` now skips rows carrying an `instructions` list. Census records, `census.json` and `bodies.bin` are unchanged; `--verify` still reports 1,588 windows / 332,234 B, 0 overlaps.
