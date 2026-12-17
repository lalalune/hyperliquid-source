# RE-010-i3924-action-dispatch-perp-coin-parsers-wave4

- **Target artifact:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component / Issue:** `action-dispatch` (`#3924`).
- **Compiler & Crate Graph:** Clean-room `#![forbid(unsafe_code)]` 2-crate workspace (`ext` + `app`), zero external Cargo dependencies, `rustc +1.95.0 --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`.

## Scope & Exact Match Summary

Reconstructs **9 complete, strictly disjoint `.eh_frame` FDEs (`3,801 / 3,801 B = 100.00%` raw-equal, `0` non-relocation diffs, `27 / 27` zero-peeking relocations placed, `0` surviving relocations)** implementing `Exchange<A>` perpetual coin parsing across both `NoopAux` (`perp_dexs` at `+0x7c0`) and `LiveAux` (`perp_dexs` at `+0x1330`):

| # | Start VA | Size | Variant | Aux Layout | Raw-Equal | Relocs Placed |
|---|----------|------|---------|------------|-----------|---------------|
| 1 | `0x2c4fcd0` | `338 B` | `parse_perp_coin` -> `Result<(&PerpDex, Perp), Error>` | `NoopAux` (`+0x7c0`) | `338 / 338 B` (`100%`) | `3 / 3` |
| 2 | `0x55bd550` | `338 B` | `parse_perp_coin` -> `Result<(&PerpDex, Perp), Error>` | `LiveAux` (`+0x1330`) | `338 / 338 B` (`100%`) | `3 / 3` |
| 3 | `0x55bd6b0` | `338 B` | `parse_perp_coin` -> `Result<(&PerpDex, Perp), Error>` | `NoopAux` (`+0x7c0`) | `338 / 338 B` (`100%`) | `3 / 3` |
| 4 | `0x2c4faf0` | `467 B` | `parse_perp_only` -> `Result<Perp, Error>` | `NoopAux` (`+0x7c0`) | `467 / 467 B` (`100%`) | `3 / 3` |
| 5 | `0x55bd190` | `467 B` | `parse_perp_only` -> `Result<Perp, Error>` | `NoopAux` (`+0x7c0`) | `467 / 467 B` (`100%`) | `3 / 3` |
| 6 | `0x55bd370` | `467 B` | `parse_perp_only` -> `Result<Perp, Error>` | `LiveAux` (`+0x1330`) | `467 / 467 B` (`100%`) | `3 / 3` |
| 7 | `0x2c66560` | `462 B` | `parse_dex_only` -> `Result<&PerpDex, Error>` | `NoopAux` (`+0x7c0`) | `462 / 462 B` (`100%`) | `3 / 3` |
| 8 | `0x55e57d0` | `462 B` | `parse_dex_only` -> `Result<&PerpDex, Error>` | `NoopAux` (`+0x7c0`) | `462 / 462 B` (`100%`) | `3 / 3` |
| 9 | `0x55e59a0` | `462 B` | `parse_dex_only` -> `Result<&PerpDex, Error>` | `LiveAux` (`+0x1330`) | `462 / 462 B` (`100%`) | `3 / 3` |

## Zero-Peeking Relocation Anchors

All `27 / 27` relocations resolve strictly from disjoint already-registered witness windows and `.rela.dyn` `R_X86_64_RELATIVE` GOT slots (zero target `.text` peeking):
- `<CharSearcher as Searcher>::next_match` (`0x43cd290`): registered `foundation` witness `node115-rsc-43cd290` (direct `rel32` call).
- `PerpDexs::get_by_name` (`0x446af70`): registered `dex-registry` witness `node115-fp-w5-dex-registry-446af70` -> unique `.rela.dyn` GOT slot `0x64e6a68`.
- `PerpDex::parse_perp` (`0x421a8b0`): registered `assets` witness `node115-fp-i3908-b2-assets-421a8b0` -> unique `.rela.dyn` GOT slot `0x64e69b8`.

## Verification

```bash
python3 -O -B research/work-items/RE-010-i3924-action-dispatch-perp-coin-parsers-wave4/verify.py --double-build --rust-tests --stage
python3 -O -B -m unittest tests/test_action_dispatch_i3924_perp_coin_parsers_wave4_115.py
```
