# RE-007-i3916-risk-liquidation-find-map-wave6

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 reconstruction of two complete first-party `risk` (Issue `#3916`) `.text` FDEs in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `0x543e990..0x543ec78` (`744 B`): `<SmallMapIter<u64, Pos64> as Iterator>::find_map` liquidation order pricing (saturating `q.saturating_mul(tick).max(1)`).
- `0x294e1d0..0x294e4bd` (`749 B`): `<SmallMapIter<u64, Pos64> as Iterator>::find_map` liquidation order pricing (checked `q.checked_mul(tick).map(|x| x.max(1)).unwrap_or(u64::MAX)`).

## Observations & Verification

- **Zero external Cargo dependencies** (`Cargo.lock` contains only the root crate), `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = false`, `#![forbid(unsafe_code)]`.
- **Total**: `2` FDEs, `1,493 B`, `0` non-relocation byte differences (`1,414 / 1,493 B = 94.71%` raw-equal after zero-peeking relocation placement).
- **Zero-peeking relocations placed (`6 / 26`)**:
  - `next_slow` direct calls resolved from non-`risk` `foundation` windows `node115-w20-sysroot-mono-513ffe0` (`0x513ffe0`) and `node115-w20-sysroot-mono-238ddb0` (`0x238ddb0`).
  - `round@got` and `panic_bounds_check@got` resolved via unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots pointing to non-`risk` `foundation` windows `node115-std-63efe40` (`0x63efe40`) and `node115-std-1680cbf` (`0x1680cbf`).
  - Remaining `.rodata` float constants, panic `Location` pointers, and `tick_size` calls (`20` relocations total) are left honestly masked.
- **Negative controls**: `+8 B` shift (`6/6` rejected), 1-bit unmasked flip (`2/2` rejected), `+1 B` VA shift (`2/2` rejected), and placement reversibility (`2/2` verified).
- **Determinism**: `--write --double-build` produces bit-identical `unlinked.bin`, `placed.bin`, and `comparison.json` across fresh temporary directories.

## Replay

```sh
cargo +1.95.0 test --manifest-path research/work-items/RE-007-i3916-risk-liquidation-find-map-wave6/Cargo.toml --offline --locked
python3 -B -O research/work-items/RE-007-i3916-risk-liquidation-find-map-wave6/verify.py --double-build
python3 -B -O -m unittest tests/test_risk_i3916_liquidation_find_map_wave6_115.py
```
