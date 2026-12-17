# RE-002-i3929-http-crypto-vendor-wave1

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Issue:** `#3929` (Stream S8 — HTTP/TLS/RPC/Router/OpenSSL pure-vendor `.text` coverage, Wave 1)
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `tikv-jemallocator=0.6.0`, `tracing=0.1.41[log]`, `tracing-core=0.1.34`, `log=0.4.35[max_level_off]`, `RUSTFLAGS="-C save-temps"` (`lane_a_thinlto`: default CGUs `hl_i3929_hcw1_a`; `lane_b_cgu1`: `-C codegen-units=1` `hl_i3929_hcw1_a`; `lane_c_boxbody`: default CGUs `hl_i3929_hcw1_b`)
- **Attribution:** `component: "foundation"`, `dependency: "vendored-crates"`, `source_kind: "published-crate rebuild"` (zero first-party credit, zero `drop_in_place`, zero `core`/`alloc`/`std` sysroot credit, zero `progress.json` gate flips)

## Summary

- **Brand-new complete `.eh_frame` `.text` FDEs:** `68` (`node115-i3929-hcw1-*`)
- **Total bytes:** `35,416 B` (`+0.0423%` of `83,719,936 B` `.text`)
- **Raw-equal bytes:** `31,258 / 35,416 B` (`88.26%`), `0` 100% raw-equal windows
- **Unique compiled templates (`bodies.bin`):** `28` (`SHA-256 0a7c10dd462f2ce9669b21e0867aa408c8d9ec2543d34d4d93d87476b724ffc9`)
- **Relocation qualification:** `0` non-relocation diffs, `2` TLS-relaxed windows, `12` `R_X86_64_TPOFF32 (23)` windows
- **Provenance & safety:** `31` `core::panic::Location`-proven windows, `0` first-party rejections, `0` overlaps with sharded `research/byte-windows/*.json` or sibling packets, `#![forbid(unsafe_code)]`, `tokio` `default-features = false` (zero `signal-hook-registry`), `101/101` permissive Linux x86-64 locked crate licenses in `licenses.json`.

## Breakdown by Crate

| Crate (locked version) | License | FDEs | Bytes |
| --- | --- | ---: | ---: |
| `hyper 0.14.29` | MIT | 6 | 13,055 |
| `jsonrpsee-core 0.26.1` | MIT | 28 | 6,188 |
| `axum 0.6.20` | MIT | 1 | 3,456 |
| `tokio 1.53.1` | MIT | 8 | 2,960 |
| `openssl 0.10.82` | Apache-2.0 | 6 | 1,850 |
| `matchit 0.7.3` | MIT AND BSD-3-Clause | 1 | 1,547 |
| `serde_core 1.0.230` | MIT OR Apache-2.0 | 8 | 1,464 |
| `axum-core 0.3.4` | MIT | 2 | 1,424 |
| `tokio-util 0.7.20` | MIT | 3 | 1,062 |
| `hashbrown 0.17.2` | MIT OR Apache-2.0 | 2 | 905 |
| `http 0.2.12` | MIT OR Apache-2.0 | 1 | 699 |
| `h2 0.3.26` | MIT | 1 | 471 |
| `tower 0.4.13` | MIT | 1 | 335 |
| **Total** | Permissive | **68** | **35,416** |

## Breakdown by Build Lane

| Lane | FDEs | Bytes |
| --- | ---: | ---: |
| `lane_a_thinlto` | 38 | 18,600 |
| `lane_b_cgu1` | 10 | 4,842 |
| `lane_c_boxbody` | 20 | 11,974 |

## Verification

```bash
p=research/work-items/RE-002-i3929-http-crypto-vendor-wave1
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -O "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_audit_i3929_http_crypto_vendor_wave1_115.py
```
