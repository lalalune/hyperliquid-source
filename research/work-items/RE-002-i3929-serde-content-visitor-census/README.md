# RE-002 · Serde ContentDeserializer, SeqDeserializer & Visitor census (node #115)

Issue #3929 (Node #115 acceptance audit — cross-component vendored-dependency `.text` coverage).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can an independently authored, `#![forbid(unsafe_code)]` Rust 1.95.0 ThinLTO workspace harness exercising unmodified crates.io `serde 1.0.229`, `serde_core 1.0.229`, `serde_json 1.0.154`, `rmp 0.8.14`, and `rmp-serde 1.3.0` (with `tikv-jemallocator 0.6.0` and `#[inline(never)]` stand-in types across untagged/internally-tagged/adjacently-tagged/flattened wrappers) match previously uncovered complete `.eh_frame` `.text` FDEs in node #115 with zero first-party leakage?

- **Matched FDEs:** **307** brand-new complete `.text` FDEs (**+68,131 bytes** total, **+57,374 raw-equal bytes**, 0 non-relocation byte differences).
- **Location proof:** 68/307 FDEs carry verified `.rela.dyn` `.data.rel.ro` `core::panic::Location` pointers into `z_vendor/` or Rust sysroot; `rejected_first_party_location = 0` (zero first-party Hyperliquid paths).
- **Attribution & gates:** Every window is tagged `dependency: "vendored-crates"`, `component: "foundation"`, `window_prefix: "node115-i3929-sq-"`. Zero `drop_in_place` glue, zero `core`/`alloc`/`std` sysroot attribution, zero first-party credit, zero gate flips.

| Crate (locked version) | License | Matched FDEs | Bytes |
| --- | --- | ---: | ---: |
| `serde_core 1.0.229` | MIT OR Apache-2.0 | 226 | 41,251 |
| `serde 1.0.229` | MIT OR Apache-2.0 | 76 | 26,060 |
| `rmp 0.8.14` | MIT | 1 | 420 |
| `serde_json 1.0.154` | MIT OR Apache-2.0 | 4 | 400 |
| **Total** | Permissive | **307** | **68,131** |

## Toolchain, provenance, and controls

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `--offline --locked`.
- All locked package licenses are recorded in [licenses.json](licenses.json) (100% permissive MIT / Apache-2.0).
- Negative and corruption controls verified in [tests/test_audit_i3929_serde_content_visitor_census_115.py](../../../tests/test_audit_i3929_serde_content_visitor_census_115.py):
  - Manifest integrity (`MANIFEST.sha256`), `#![forbid(unsafe_code)]`, zero `unsafe`, zero `drop_in_place` / harness / sysroot symbol leaks.
  - Flipping any unmasked byte fails `tools/byte_progress.compare`.
  - Truncating FDE extent fails exact `.eh_frame` boundary verification.
  - Injecting a synthetic first-party `/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42` `core::panic::Location` causes `check_location_proof` to reject the candidate.
- Limits: Matched bodies are monomorphizations over stand-in harness types; they prove unmodified vendored dependency codegen at these 307 FDEs and do not identify first-party caller types or resolve remaining unplaced relocations. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-serde-content-visitor-census
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_serde_content_visitor_census_115.py
```

Raw build/generation log is recorded in [offline.log](offline.log).
