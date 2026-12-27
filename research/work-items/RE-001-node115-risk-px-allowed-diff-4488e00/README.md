# RE-001-node115-risk-px-allowed-diff-4488e00

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x4488e00..0x44895ee` (`2,030 B`, FDE `#81398` / `0xebcf8c`, CIE `0xca6ed8`, `NO-LSDA`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`105,896,032 B`, `sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x4488e00..0x44895ee` (`2,030 B`, file offset `0x4487e00`, body `sha256: 811c80d7c06174504a73669d760882d837688952f8ab081a2d5c561579862bc2`)
- **Callers:** `9` indirect GOT calls (`FF 15`) through RELA slot `0x64e5a70 -> 0x4488e00` (`0x23e1b3b`, `0x23ecefd`, `0x23edf88`, `0x58f053a`, `0x58f2a0a`, `0x5902edc`, `0x5903cfb`, `0x590ac3c`, `0x590ba5b`); `0` direct `E8` calls.
- **Semantic Role:** First-party `risk`/`l1` order price deviation guard (`is_px_within_allowed_diff(&Clearinghouse, bool, usize, Side, u64, &Time) -> bool`):
  - Determines main-dex vs HIP-3 mode (`+0x378`) and resolves optional anchor price via `Oracle::anchor_px` (`0x38bb170`, `GOT 0x64e78b0`).
  - Resolves per-asset relative cap (`max_diff`): HIP-3 non-normal assets (`MarginMode != Normal` at `AssetInfo + 0x1c`) use `map_338` (default `0.5`); otherwise `map_318` override, falling back to `PerpMeta::margin_table` (`0x3c43150`, `GOT 0x64e6dc0`) first-tier `max_leverage` (default `3`, yielding `0.2` when `< 6` else `1.0 / f64::from(lev)`).
  - For HIP-3 non-normal assets, enforces dual checks: `px` against `anchor.unwrap_or(oracle.mark_px)` (`oracle.rs:433:18`) within `max_diff`, AND `px` against `oracle.oracle_px` (`oracle.rs:438:18`) within `map_358` (default `2.0`).
  - For main-dex / normal assets, enforces a single check of `px` against `anchor.unwrap_or(if is_main { mark_px } else { oracle_px })` within `max_diff`.
- **Cleanliness:** `0` external crates, `0` registry sources in `Cargo.lock`, `0` `-C llvm-args`, `#![forbid(unsafe_code)]` on both workspace crates (`dep`, `risk`).

## Verification Metrics

- **Extent:** `2,030 / 2,030 B` exact (`+0 B`)
- **Non-relocation equality:** `1,910 / 1,910 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Relocations:** `30 / 30` exact (`21` `R_X86_64_PC32`, `3` `R_X86_64_PLT32`, `6` `R_X86_64_GOTPCREL`)
- **Unwind:** exact CIE `0xca6ed8` (`zR`, `NO-LSDA`) and exact `61 / 61` CFA opcode bytes (peak CFA `rsp+144 = 0x90`, FDE `#81398` / `0xebcf8c`)
- **Negative controls:** `12 / 12` rejected live, `11 / 11` rejected offline

## Commands

```bash
python3 research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00/verify.py --check --controls
python3 research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00/verify.py --rebuild --controls
python3 -m unittest tests/test_risk_px_allowed_diff_4488e00_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00/harness/Cargo.toml
(cd research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00 && sha256sum -c MANIFEST.sha256)
```
