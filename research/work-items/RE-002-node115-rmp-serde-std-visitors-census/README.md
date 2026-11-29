# RE-002: Node #115 `rmp-serde` Standard Container/Tuple/Option/Map Visitor Census (Wave 15)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "foundation"`, zero first-party credit; unmodified crates.io `rmp = "=0.8.14"` `MIT`, `rmp-serde = "=1.3.0"` `MIT`, `serde = "=1.0.229"` / `serde_core = "=1.0.229"` `MIT OR Apache-2.0`, `serde_json = "=1.0.154"` `MIT OR Apache-2.0`, `indexmap = "=2.7.1"` `Apache-2.0 OR MIT`, `tikv-jemallocator = "=0.6.0"` `MIT/Apache-2.0`)
- **Window prefix**: `node115-rmp-stdv-w15-`
- **Matched windows**: **424** complete `.eh_frame` `.text` FDEs = **+439,116 B** (**+0.52451%** of `.text`, **411,396 / 439,116 B = 93.69%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:indexmap`: **7** FDEs / **2,674 B**
  - `vendored-crates:rmp-serde`: **162** FDEs / **359,989 B**
  - `vendored-crates:serde_core`: **255** FDEs / **76,453 B**
- **Direct `.data.rel.ro` `Location`-proven**: **378** FDEs / **417,203 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **48,531 B** across **50** deduplicated compiled templates (`SHA-256 7ec8e8276a9118faa5528b72d024db5ef270fbfc02b47cdb50534e5e3288f961`).

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-rmp-serde-std-visitors-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-std-visitors-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-std-visitors-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rmp_serde_std_visitors_census_115 -v
```
