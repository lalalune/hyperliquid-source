# RE-002 · Tokio task harness & Rayon/Crossbeam vtable census (node #115)

Issue #3929 (Node #115 acceptance audit — cross-component vendored-dependency `.text` coverage).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can an independently authored, `#![forbid(unsafe_code)]` Rust 1.95.0 ThinLTO workspace harness exercising unmodified crates.io `tokio 1.53.1`, `rayon 1.10.0`, `rayon-core 1.12.1`, and `crossbeam-deque 0.8.5` (with `tikv-jemallocator 0.6.0` and named x86-64 psABI TLS relaxations) match previously uncovered complete `.eh_frame` `.text` FDEs in node #115 with zero first-party leakage?

- **Matched FDEs:** **178** brand-new complete `.text` FDEs (**+79,058 bytes** total, **+67,165 raw-equal bytes**, 0 non-relocation byte differences).
- **TLS psABI relaxations:** 39 windows verified byte-for-byte under `tools/byte_progress.compare` (`gottpoff-ie-le` / `tlsgd-gd-le` / `tlsgd-gd-ie`).
- **Location proof:** 138/178 FDEs carry verified `.rela.dyn` `.data.rel.ro` `core::panic::Location` pointers into `z_vendor/` or Rust sysroot; `rejected_first_party_location = 0` (zero first-party Hyperliquid paths).
- **Attribution & gates:** Every window is tagged `dependency: "vendored-crates"`, `component: "foundation"`, `window_prefix: "node115-i3929-tr-"`. Zero `drop_in_place` glue, zero `core`/`alloc`/`std` sysroot attribution, zero first-party credit, zero gate flips.

| Crate (locked version) | License | Matched FDEs | Bytes |
| --- | --- | ---: | ---: |
| `tokio 1.53.1` | MIT | 121 | 52,666 |
| `rayon-core 1.12.1` | MIT OR Apache-2.0 | 50 | 24,777 |
| `crossbeam-epoch 0.9.21` | MIT OR Apache-2.0 | 4 | 649 |
| `rayon 1.10.0` | MIT OR Apache-2.0 | 2 | 486 |
| `crossbeam-deque 0.8.5` | MIT OR Apache-2.0 | 1 | 480 |
| **Total** | Permissive | **178** | **79,058** |

## Toolchain, provenance, and controls

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `--offline --locked`.
- All locked package licenses are recorded in [licenses.json](licenses.json) (100% permissive MIT / Apache-2.0 / Unicode-3.0).
- Negative and corruption controls verified in [tests/test_audit_i3929_tokio_rayon_vtable_census_115.py](../../../tests/test_audit_i3929_tokio_rayon_vtable_census_115.py):
  - Manifest integrity (`MANIFEST.sha256`), `#![forbid(unsafe_code)]`, zero `unsafe`, zero `drop_in_place` / harness / sysroot symbol leaks.
  - Flipping any unmasked byte fails `tools/byte_progress.compare`.
  - Truncating FDE extent fails exact `.eh_frame` boundary verification.
  - Injecting a synthetic first-party `/home/ubuntu/hl/l1/src/exchange.rs:42` `core::panic::Location` causes `check_location_proof` to reject the candidate.
- Limits: Matched bodies are monomorphizations over stand-in harness types; they prove unmodified vendored dependency codegen at these 178 FDEs and do not identify first-party caller types or resolve remaining unplaced relocations. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-tokio-rayon-vtable-census
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_tokio_rayon_vtable_census_115.py
```

Raw build/generation log is recorded in [offline.log](offline.log).
