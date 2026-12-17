# RE-002-i3929-serde-prim-vendor-wave1

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Issue:** `#3929` (Stream S8 — `serde`/`serde_core`/`serde_json`/`rmp-serde`/`primitive-types` pure-vendor `.text` coverage, Wave 2)
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `tikv-jemallocator=0.6.0`, `RUSTFLAGS="-C save-temps"` (`lane_prim`: `hl_i3929_spw1_prim`; `lane_w2`: `hl_i3929_spw1_w2`; `lane_gm`: `hl_i3929_spw1_gm`; `lane_rmp`: `hl_i3929_spw1_rmp`)
- **Attribution:** `component: "foundation"`, `dependency: "vendored-crates"`, `source_kind: "published-crate rebuild"` (zero first-party credit, zero `drop_in_place`, zero `core`/`alloc`/`std` sysroot credit, zero `progress.json` gate flips)

## Summary

- **Brand-new complete `.eh_frame` `.text` FDEs:** `106` (`node115-i3929-spw1-*`)
- **Total bytes:** `34,472 B` (`+0.0412%` of `83,719,936 B` `.text`)
- **Raw-equal bytes:** `31,813 / 34,472 B` (`92.29%`), `0` 100% raw-equal windows
- **Unique compiled templates (`bodies.bin`):** `41` (`SHA-256 0248b6026dac896ee57a5a181602c89220dd8e4b82b97a3342b7643357882de3`)
- **Relocation qualification:** `0` non-relocation diffs, `0` TLS-relaxed windows, `0` `R_X86_64_TPOFF32` windows
- **Provenance & safety:** `17` `core::panic::Location`-proven windows, `0` first-party rejections, `0` harness-symbol references, `0` overlaps with sharded `research/byte-windows/*.json` or sibling packets, `#![forbid(unsafe_code)]`, zero `signal-hook-registry`, `65/65` permissive Linux x86-64 locked crate licenses in `licenses.json`.

## Breakdown by Crate

| Crate (locked version) | License | FDEs | Bytes |
| --- | --- | ---: | ---: |
| `serde_core 1.0.229` | MIT OR Apache-2.0 | 26 | 9,920 |
| `serde_json 1.0.154` | MIT OR Apache-2.0 | 25 | 9,783 |
| `rmp-serde 1.3.0` | MIT | 20 | 5,198 |
| `serde 1.0.229` | MIT OR Apache-2.0 | 11 | 4,421 |
| `primitive-types 0.12.2` | MIT OR Apache-2.0 | 15 | 2,613 |
| `rmp 0.8.14` | MIT | 1 | 1,744 |
| `impl-serde 0.4.0` | MIT OR Apache-2.0 | 5 | 628 |
| `hashbrown 0.17.2` | MIT OR Apache-2.0 | 3 | 165 |
| **Total** | Permissive | **106** | **34,472** |

## Breakdown by Build Lane

| Lane | FDEs | Bytes |
| --- | ---: | ---: |
| `lane_prim` | 55 | 17,458 |
| `lane_w2` | 36 | 12,210 |
| `lane_gm` | 13 | 4,016 |
| `lane_rmp` | 2 | 788 |

## Verification

```bash
p=research/work-items/RE-002-i3929-serde-prim-vendor-wave1
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -O "$p/census.py" --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_audit_i3929_serde_prim_vendor_wave1_115.py
```
