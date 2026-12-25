# RE-007-i3920-dex-registry-abstraction-wave2

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **3 complete Node #115 `.eh_frame` FDEs** (`+1,218 B` `.text`, **`0` non-relocation byte diffs**) belonging to `component:dex-registry` (`#3920`), using repo-vendored `tikv-jemallocator =0.6.0` (matching Node #115's `_rjem_sdallocx` deallocation calls).

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `lto="thin"`, `codegen-units=16`, `overflow-checks=true`, `-Csave-temps -Cllvm-args=-import-instr-limit=50`, `--offline --locked`)

## Scope and Recovered Semantics

All 3 FDEs are the Direct (`Exchange`), Timed (`TimedExchange`), and Recording (`RecordingExchange`) copies of `begin_user_abstraction`: checks `is_unified && collateral_tokens.contains_key(&token)` (`L1Map<u64, Row2>` at `+0x6c8`), invokes `collect` with flag `1` or `0` (dropping any returned `Vec<u64>` via `_rjem_sdallocx`), then dispatches to `unified_begin(..., 2, 3)` when `is_unified` else Spot-to-`loc` `transfer` (dropping any `L1Error`).

| Window ID | Address Range | Bytes | Variant | Relocs | Non-Reloc Diffs |
|---|---|---:|---|---:|---:|
| `node115-dex-registry-abs-w2-begin-direct-2a88af0` | `0x2a88af0..0x2a88c86` | 406 | Direct `begin_fn` | 7 | 0 |
| `node115-dex-registry-abs-w2-begin-timed-5588d90` | `0x5588d90..0x5588f26` | 406 | Timed `begin_fn` | 7 | 0 |
| `node115-dex-registry-abs-w2-begin-rec-5588f30` | `0x5588f30..0x55890c6` | 406 | Recording `begin_fn` | 7 | 0 |

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3920-dex-registry-abstraction-wave2/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest tests/test_dex_registry_i3920_abstraction_wave2_115.py
```
