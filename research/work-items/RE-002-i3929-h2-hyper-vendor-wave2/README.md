# RE-002-i3929-h2-hyper-vendor-wave2

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Issue:** `#3929` (Stream S8 — HTTP/2, `hyper`, `hyper-tls`, `tokio-native-tls`, `futures-util` pure-vendor `.text` coverage, Wave 3)
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `tikv-jemallocator=0.6.0`, `tracing=0.1.41[log]`, `tracing-core=0.1.34`, `log=0.4.35[max_level_off]`, `RUSTFLAGS="-C save-temps"` (`lane_h1416_def`: `w_h1416` default CGUs; `lane_h1416_cgu1`: `w_h1416` `-C codegen-units=1`; `lane_h1429_ext`: `w_h1429` default CGUs; `lane_h1432_h227`: `w_h1432` default CGUs)
- **Attribution:** `component: "foundation"`, `dependency: "vendored-crates"`, `source_kind: "published-crate rebuild"` (zero first-party credit, zero `drop_in_place`, zero `core`/`alloc`/`std` sysroot credit, zero `progress.json` gate flips)

## Summary

- **Brand-new complete `.eh_frame` `.text` FDEs:** `21` (`node115-i3929-hhw2-*`)
- **Total bytes:** `27,682 B` (`+0.0331%` of `83,719,936 B` `.text`)
- **Raw-equal bytes:** `24,850 / 27,682 B` (`89.77%`), `0` 100% raw-equal windows
- **Unique compiled templates (`bodies.bin`):** `17` (`SHA-256 aac55307fdffa3bfb58fd362398f4b1ec1ade9abfc14ba4cc152cc0b3a456ca2`)
- **Relocation qualification:** `0` non-relocation diffs, `0` TLS-relaxed windows, `0` `R_X86_64_TPOFF32` windows
- **Provenance & safety:** `13` `core::panic::Location`-proven windows, `0` first-party rejections, `0` harness-symbol references, `0` overlaps with sharded `research/byte-windows/*.json`, `#![forbid(unsafe_code)]`, `tokio` `default-features = false` (zero `signal-hook-registry`), `85/85` permissive Linux x86-64 locked crate licenses in `licenses.json`.

## Breakdown by Crate

| Crate (locked version) | License | FDEs | Bytes |
| --- | --- | ---: | ---: |
| `h2 0.3.26` / `0.3.27` | MIT | 6 | 18,517 |
| `hyper 0.14.16` / `0.14.29` | MIT | 9 | 5,909 |
| `futures-util 0.3.31` / `0.3.34` | MIT OR Apache-2.0 | 4 | 2,714 |
| `tokio 1.53.1` | MIT | 1 | 354 |
| `tokio-native-tls 0.3.1` | MIT | 1 | 188 |
| **Total** | Permissive | **21** | **27,682** |

## Breakdown by Build Lane

| Lane | FDEs | Bytes |
| --- | ---: | ---: |
| `lane_h1429_ext` | 7 | 12,019 |
| `lane_h1416_def` | 9 | 10,084 |
| `lane_h1416_cgu1` | 4 | 3,449 |
| `lane_h1432_h227` | 1 | 2,130 |

## Verification

```bash
p=research/work-items/RE-002-i3929-h2-hyper-vendor-wave2
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -O "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_audit_i3929_h2_hyper_vendor_wave2_115.py
```
