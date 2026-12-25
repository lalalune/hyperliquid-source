# RE-007-i3920-dex-registry-abstraction-wave3

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **4** net-new uncovered Linux x86-64 **Node #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) `component:dex-registry` (Issue `#3920`) `.eh_frame` FDEs (**`+6,944 B`**, **`0` external crates**, **`0` non-relocation byte diffs**).

## Reconstructed Windows

| Window ID | Address Range | Size | Raw-Equal | Relocs | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-dex-registry-abs-w3-nrl-rec-558ee20` | `0x558ee20..0x558f38b` | `1,387 B` | `1,282 B` | `33` | `0` |
| `node115-dex-registry-abs-w3-nrl-timed-558fe10` | `0x558fe10..0x559037b` | `1,387 B` | `1,281 B` | `33` | `0` |
| `node115-dex-registry-abs-w3-nrl-inlined-rec-558cc90` | `0x558cc90..0x558d4b5` | `2,085 B` | `1,976 B` | `33` | `0` |
| `node115-dex-registry-abs-w3-nrl-inlined-timed-5590380` | `0x5590380..0x5590ba5` | `2,085 B` | `1,976 B` | `33` | `0` |

## Semantics

All 4 FDEs implement the no-rate-limit `with_asset_no_rate_limit` abstraction dispatcher on `RecordingExchange` (`perp_dexs` `+0x1330`, `user_states` `+0x14d8`, `rate_limiters` `+0x1520`, `total_abs_ops` `+0x1618`, `dex_abs_enabled` `+0x4e1f`) and `TimedExchange` (`+0x7c0`, `+0x968`, `+0x9b0`, `+0xaa8`, `+0x42af`):
- Routes `UserAbstraction` (`UnifiedAccount`, `PortfolioMargin`, `DexAbstraction`, `Default`, `Disabled`) through `Route::{Direct, FromMain(dex), Shared}` with `Switch::{Off, On}` DEX abstraction toggle and `Kind::B(_)` bypass check.
- `0x558ee20` / `0x558fe10` (`1,387 B`) invoke an out-of-line closure capturing a `96 B` struct with a `nounwind` `DropField` at `+0x48` and returning a `112 B` `align(16)` `Drop` result (`Ret64`).
- `0x558cc90` / `0x5590380` (`2,085 B`) inline the closure body wrapping `depth` (`+0x58`) saturating inc/dec around `inner_action(BigArg, User, DropArg, &mut State, bool) -> Ret64` with `Cap2085` layout (`+0x00`, `+0x48`, `+0xa8`, `+0xb0`).

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3920-dex-registry-abstraction-wave3/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_dex_registry_i3920_abstraction_wave3_115.py
```
