# RE-002: Node #115 `serde_json` / `rmp-serde` / `serde` Serialization & `private::de` Census (Wave 14)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "foundation"`, zero first-party credit; unmodified crates.io `rmp = "=0.8.14"` `MIT`, `rmp-serde = "=1.3.0"` `MIT`, `serde = "=1.0.229"` / `serde_core = "=1.0.229"` `MIT OR Apache-2.0`, `serde_json = "=1.0.154"` `features = ["raw_value"]` `MIT OR Apache-2.0`, `tikv-jemallocator = "=0.6.0"` `MIT/Apache-2.0`)
- **Window prefix**: `node115-ser-w14-`
- **Matched windows**: **266** complete `.eh_frame` `.text` FDEs = **+115,690 B** (**+0.13819%** of `.text`, **106,775 / 115,690 B = 92.29%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:rmp-serde`: **72** FDEs / **81,038 B**
  - `vendored-crates:serde_core`: **128** FDEs / **26,153 B**
  - `vendored-crates:serde_json`: **66** FDEs / **8,499 B**
- **Direct `.data.rel.ro` `Location`-proven**: **97** FDEs / **84,966 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **17,819 B** across **48** deduplicated compiled templates (`SHA-256 71ea2fbe0c237b6e8d1366ed290ac63827b7a2324106fc396292f67cfac6a87c`).

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-ser-encode-wave14-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-ser-encode-wave14-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-ser-encode-wave14-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_ser_encode_wave14_census_115 -v
```

Note (2026-12-11): after RE-009-ctx-encoder-115 merged, its `contexts.json` FDE disassembly contexts (0x4e0f0d0..0x4e0f1ed, 0x526e2b0..0x526e31c) coincided with this packet's windows and were picked up by the broad peer-JSON scan in `load_occupied_intervals`. RE-009 requests no byte coverage and no packet with instruction-listing rows sources a `research/byte-windows.json` window, so `census.py` now skips rows carrying an `instructions` list. Census records, `census.json` and `bodies.bin` are unchanged; `--verify` still reports 266 windows / 115,690 B, 0 overlaps.
