# RE-002: Node #115 `revm 41.0.0` / `alloy-trie 0.9.5` / `alloy-consensus` / Precompile Census (Wave 18 Part 2)

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`component: "evm"`, zero first-party credit; unmodified crates.io `revm 41.0.0`, `alloy-trie 0.9.5`, `alloy-consensus 1.7.3`, `alloy-rlp 0.3.17`, `alloy-primitives 1.5.2`, `nybbles 0.4.8`, `ruint 1.18.0`, `keccak-asm 0.1.6`, `tikv-jemallocator 0.6.0`, full SPDX list in `licenses.json`)
- **Window prefix**: `node115-revm-w18-`
- **Matched windows**: **767** complete `.eh_frame` `.text` FDEs = **+85,390 B** (**+0.10199%** of `.text`, **80,432 / 85,390 B = 94.19%** raw-equal, 0 relaxations, 0 overlaps, 0 first-party `Location` leakage):
  - `vendored-crates:revm-interpreter`: **255** FDEs / **24,061 B**
  - `vendored-crates:bytes`: **198** FDEs / **19,018 B**
  - `rust-alloc`: **125** FDEs / **15,719 B**
  - `vendored-crates:serde_core`: **83** FDEs / **9,010 B**
  - `rust-core`: **30** FDEs / **7,407 B**
  - `rust-std`: **32** FDEs / **2,404 B**
  - `vendored-crates:alloy-primitives`: **13** FDEs / **2,001 B**
  - `vendored-crates:serde_json`: **6** FDEs / **1,896 B**
  - `vendored-crates:revm-precompile`: **12** FDEs / **1,752 B**
  - `vendored-crates:hashbrown`: **3** FDEs / **1,081 B**
  - `vendored-crates:ruint`: **6** FDEs / **561 B**
  - `native-libraries`: **4** FDEs / **480 B**
- **Direct `.data.rel.ro` `Location`-proven**: **64** FDEs / **8,336 B** (`0` first-party path leakage).
- **Compact storage**: `bodies.bin` = **18,384 B** across **156** deduplicated compiled templates (`SHA-256 ab486b934ef5b1bc1f51a0f11e826719f323fe80312e0e5305957f6bad960d7d`).

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-revm-alloy-wave18-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-revm-alloy-wave18-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-revm-alloy-wave18-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_revm_alloy_wave18_census_115 -v
```
