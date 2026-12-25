# RE-007-i3920-dex-registry-abstraction-wave1

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **9 complete Node #115 `.eh_frame` FDEs** (`+18,643 B` `.text`, **`0` external crates**, **`0` non-relocation byte diffs**) belonging to `component:dex-registry` (`#3920`).

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level=3`, `lto="thin"`, `codegen-units=16`, `overflow-checks=true`, `-Csave-temps`, `--offline --locked`, `0` external crates)

## Scope and Recovered Semantics

All 9 FDEs are monomorphizations of the `dex-registry` perp clearinghouse abstraction wrapper (`with_perp_ch`), which divides `asset / 10_000` to obtain `pdi`, inspects the user's `UserAbstraction` class (`Default=0`, `Disabled=1`, `DexAbstraction=2`, `PortfolioMargin=3`, `UnifiedAccount=4`), applies the `disable_unified` (`+0x7b8`) and `disable_pm` (`+0x7b9`) gates plus `dex_abs_enabled` (`+0x42af` Direct/Timed, `+0x4e1f` Recording), executes rate-limiting (`L1Err::Limited = 0x186`), collateral `begin`/`end`/spot-perp `transfer` wrapping, and `depth` (`+0x58`) saturating increment/decrement around the clearinghouse mutation:

| Window ID | Address Range | Bytes | Variant | Relocs | Non-Reloc Diffs |
|---|---|---:|---|---:|---:|
| `node115-dex-registry-abs-w1-direct-u64-2c2d6f0` | `0x2c2d6f0..0x2c2de60` | 1,904 | Direct (`u64`) | 44 | 0 |
| `node115-dex-registry-abs-w1-direct-f64-2c2f930` | `0x2c2f930..0x2c30093` | 1,891 | Direct (`f64`) | 44 | 0 |
| `node115-dex-registry-abs-w1-direct-bool-u32-2c2cf50` | `0x2c2cf50..0x2c2d6e6` | 1,942 | Direct (`bool, u32`) | 44 | 0 |
| `node115-dex-registry-abs-w1-timed-u64-556b3a0` | `0x556b3a0..0x556bbf5` | 2,133 | Timed (`u64`) | 49 | 0 |
| `node115-dex-registry-abs-w1-timed-f64-556fdf0` | `0x556fdf0..0x557065c` | 2,156 | Timed (`f64`) | 49 | 0 |
| `node115-dex-registry-abs-w1-timed-bool-u32-556ab20` | `0x556ab20..0x556b394` | 2,164 | Timed (`bool, u32`) | 49 | 0 |
| `node115-dex-registry-abs-w1-rec-u64-556bc00` | `0x556bc00..0x556c455` | 2,133 | Recording (`u64`) | 49 | 0 |
| `node115-dex-registry-abs-w1-rec-f64-556f580` | `0x556f580..0x556fdec` | 2,156 | Recording (`f64`) | 49 | 0 |
| `node115-dex-registry-abs-w1-rec-bool-u32-556a2a0` | `0x556a2a0..0x556ab14` | 2,164 | Recording (`bool, u32`) | 49 | 0 |

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3920-dex-registry-abstraction-wave1/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest tests/test_dex_registry_i3920_abstraction_wave1_115.py
```
