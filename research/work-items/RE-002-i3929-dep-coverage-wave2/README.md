# RE-002-i3929-dep-coverage-wave2

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Issue:** `#3929` (pure-vendor dependency `.text` coverage, Wave 2)
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3, overflow-checks=true, lto="thin", tikv-jemallocator=0.6.0 (lane_a_thinlto: rlib+bin default CGUs; lane_b_cgu1: single-crate -C codegen-units=1)`
- **Attribution:** `component: "foundation"`, `dependency: "vendored-crates"`, `source_kind: "published-crate rebuild"` (zero first-party credit, zero `drop_in_place`, zero `core`/`alloc`/`std` sysroot credit, zero `progress.json` gate flips)

## Summary

- **Brand-new complete `.eh_frame` `.text` FDEs:** `151`
- **Total bytes:** `61,394 B` (`+0.0733%` of `83,719,936 B` `.text`)
- **Raw-equal bytes:** `51,342 / 61,394 B` (`83.63%`), `0` 100% raw-equal windows
- **Relocation qualification:** `0` non-relocation diffs, `4` TLS-relaxed windows, `74` `R_X86_64_TPOFF32 (23)` windows (`std::panicking::panic_count::LOCAL_PANIC_COUNT` local-exec `%fs:imm32` verified directly by `tools/byte_progress.compare`)
- **Provenance & safety:** `122` `core::panic::Location`-proven windows, `0` first-party rejections, `0` overlaps with sharded `research/byte-windows/*.json` or sibling packets, `#![forbid(unsafe_code)]`, `tokio` `default-features = false` (zero `signal-hook-registry`).

## Breakdown by Crate

| Crate | FDEs | Bytes |
| --- | ---: | ---: |
| `tokio` | 151 | 61,394 |

## Breakdown by Build Lane

| Lane | FDEs | Bytes |
| --- | ---: | ---: |
| `lane_a_thinlto` | 87 | 53,574 |
| `lane_b_cgu1` | 64 | 7,820 |

## Verification

```bash
python3 -O research/work-items/RE-002-i3929-dep-coverage-wave2/census.py --verify --rebuild
python3 -O -B -m unittest tests/test_audit_i3929_dep_coverage_wave2_115.py
```

## Build provenance

[offline.log](offline.log) is the raw output of `census.py --verify --rebuild` on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2): both lanes build and it prints `VERIFIED: 151 FDEs, 61,394 B (51,342 raw-equal)`. The harness
takes tokio 1.53.1, memchr 2.8.4 and tikv-jemallocator 0.6.0 from crates.io (`cargo fetch --locked` first; Cargo.lock
pins their checksums), not from the repository tree. The log also shows that the registry tokio 1.53.1 `src/` is
identical to `src/net-utils/vendor/tokio-1.53.1/src`; the two Cargo.toml files differ only in Windows-only
dependency entries, which a Linux build does not use.
