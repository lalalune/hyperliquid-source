# RE-007 #3916 — Risk `0x54400d0..0x5440244` (`L1Iter::find_map`, 372 B)

Clean-room MIT Rust reconstruction and zero-peeking ELF relocation verification for Linux x86-64 **Hyperliquid `hl-node` #115**:

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `risk` (`#3916`)
- **Window ID:** `node115-fp-risk-position-find-map-54400d0`
- **FDE bounds (`.eh_frame`):** `0x54400d0..0x5440244` (`372 B`, `lsda = None`)

## Static Binary Evidence

1. **Direct callers in `risk` position-row collector:**
   - Caller FDE: `0x5b87d90..0x5b88156` (`966 B`, `risk`, `<Vec<Row> as SpecFromIterNested>::from_iter`)
   - Call sites: `0x5b87db3` (`e8 18 83 8b ff`) and `0x5b88003` (`e8 c8 80 8b ff`), both calling `0x54400d0`.
2. **Recovered semantics:**
   - Iterates `L1Iter<u64, Pos>` (`Large(btree_map::Iter)` vs `Small(vec_deque::Iter)` with niche tag `2` at `+0x00`, stride `0x48` bytes = `u64` asset + `0x40`-byte `Pos`).
   - Skips flat positions where `pos.szi == 0` (offset `+0x10` of `Pos`).
   - Dispatches `Mode` (`#[repr(u8)]` tag at `[r12+0x00]`) to build the 16-byte `Source` enum (`Live(&mut Cache, &Table)` storing `&Table` at `+0x08` and non-null `&mut Cache` at `+0x00`, vs `Dex(&Table)` storing `&Table` at `+0x08` and null niche `0` at `+0x00`).
   - Invokes `position_row` (`0x514d080`) and returns the first `Some(Row)` (`tag != 2`, copying the remaining `0x88` payload bytes via `memcpy`), or `None` (`tag = 2`) when exhausted.
3. **Zero-peeking relocation placement (`3/3` resolved, `0` surviving):**
   - `+0x70` (`R_X86_64_PLT32`, addend `-4`): `position_row` -> already-registered `node115-info-api-i3921-514d080` (`0x514d080`).
   - `+0xd4` (`R_X86_64_PLT32`, addend `-4`): `btree_map::Iter::next` -> already-registered `node115-w20-sysroot-mono-513ffe0` (`0x513ffe0`).
   - `+0x158` (`R_X86_64_REX_GOTPCRELX`, addend `-4`): `memcpy` -> unique `.rela.dyn` `R_X86_64_GLOB_DAT` slot (`0x64df508`).
   - Zero reads of target `.text` occur during relocation resolution.

## Verification Results

- **Crate safety:** `#![forbid(unsafe_code)]`, `edition = "2021"`, **zero external crates**, `profile.release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `overflow-checks = true`), `rustc 1.95.0 (59807616e 2026-04-14)`.
- **Determinism:** Two fresh isolated builds (`CARGO_TARGET_DIR`, `CARGO_HOME`, `CARGO_INCREMENTAL=0`) produce byte-identical unplaced `bodies.bin` and identical SHT_RELA records.
- **Byte comparison (`byte_progress.compare`):**
  - Unplaced (`bodies.bin`): `360 / 372 B` raw-equal, `360 / 360 B` outside relocations (`0` non-relocation diffs), `relocation_qualified = True`.
  - Placed (`placed.bin`): **`372 / 372 B` (`100.00%` raw-equal)**, `0` surviving relocations (`surviving_relocations = []`).
- **Controls:**
  - `cargo +1.95.0 test --offline --locked`: `3/3` PASS (`skips_zero_szi_and_resolves_live_mode_on_small_vecdeque`, `resolves_dex_mode_on_large_btreemap`, `empty_iterators_return_none`).
  - Source negative control (`--cfg ctl_include_zero_szi`, omitting the `pos.szi == 0` guard): rejected.
  - `12` fail-closed mutation controls: all `12/12` rejected.

## Reproduce

```sh
# Offline verification against committed bodies.bin / placed.bin / records.json:
python3 -B -O research/work-items/RE-007-i3916-risk-position-find-map-54400d0/verify.py
(cd research/work-items/RE-007-i3916-risk-position-find-map-54400d0 && sha256sum -c MANIFEST.sha256)
python3 -B -O -m unittest -v tests/test_risk_i3916_position_find_map_54400d0_115.py

# Full deterministic double-rebuild + source negative control + cargo test (requires rustc +1.95.0):
python3 -B -O research/work-items/RE-007-i3916-risk-position-find-map-54400d0/verify.py --rebuild
```
