# RE-002 #11363 · Major `.data` statics (`k256` `GEN_LOOKUP_TABLE` + `std` statics, 34,141 B)

- **Issue:** Part of #11363 (parent #3929, delivery area 4 — sections outside `.text`).
- **Component:** `foundation` (`vendored-crates` + `rust-std`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim status:** Compiled-source data equality against a Rust 1.95.0 ThinLTO build of `k256 0.13.3` (`precomputed-tables`) and published `rustc 1.95.0` `libstd`. Static parsing only; captured node binary is never executed.

## Result (5 objects, 34,141 B — raising `.data` coverage from 20.5% to 71.8%)

| ELF VA | Size | Dependency | Symbol | Relocations |
| --- | ---: | --- | --- | ---: |
| `0x64f3cd8` | 31,704 B | `vendored-crates` | `k256::arithmetic::mul::GEN_LOOKUP_TABLE` (`k256 0.13.3`) | 1 (`+31696 -> 0x2f265e0` registered `precompute_gen_lookup_table`) |
| `0x64fe400` | 1 B | `rust-std` | `std::panicking::default_hook::FIRST_PANIC` | 0 |
| `0x64fe408` | 64 B | `rust-std` | `std::io::stdio::STDOUT` | 0 |
| `0x64fe450` | 2,368 B | `rust-std` | `std::backtrace_rs::symbolize::gimli::Cache::with_global::MAPPINGS_CACHE` | 0 |
| `0x64fed90` | 4 B | `rust-std` | `std::rt::cleanup::CLEANUP` | 0 |

## Reproduce and verify

```sh
python3 research/work-items/RE-002-i11363-data-k256-std-statics/verify.py
python3 -m unittest -v tests/test_i11363_data_k256_std_statics_115.py
(cd research/work-items/RE-002-i11363-data-k256-std-statics && sha256sum -c MANIFEST.sha256)
```
