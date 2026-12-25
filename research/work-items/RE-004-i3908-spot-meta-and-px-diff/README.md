# RE-004 (`#3908` Batch 1): Node #115 `assets` `SpotMeta` Lookups and Relative Price Adjustment FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes)
- **Coordinate system**: ELF virtual addresses in `.text` (`address = 0x1419300`, `offset = 0x1418300`, `size = 0x4fd7800`) validated against exact `.eh_frame` FDE bounds via `tools/fde_extents.py::fde_extents`.
- **Toolchain & build options**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, target `x86_64-unknown-linux-gnu`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `[profile.release.package.hl_i3908_b1_l1] codegen-units = 256`, `RUSTFLAGS='-C save-temps'`, `#![forbid(unsafe_code)]`, **0 external crates**.
- **Claim status**: observation (compiled-byte comparison against authenticated node #115 `.text` bytes via `tools/byte_progress.py::compare`); inferred struct/method/field names are explicitly marked as inferences below. Component `identity` gate remains `false`.

## Bounded question

Can 8 previously uncovered complete first-party `assets` `.text` FDEs (`4` `SpotMeta` lookup/classification methods in `l1/src/spot_meta.rs` + `4` relative price-diff & tick-divisor rounding functions in `l1/src/qtys`, totaling `2,640 B`) be reproduced byte-for-byte (relocation-qualified) from independently authored, zero-dependency `#![forbid(unsafe_code)]` Rust?

## Observations and per-FDE comparison results

All **8 / 8** complete `.eh_frame` `.text` FDEs (**2,640 B**, **6 unique compiled bodies** in `bodies.bin`, SHA-256 `0cdaffd3ba59eb4ccc5511e1de998003d06d967ed1e3a74cfe64e2b0b1666214`) match with **0 non-relocation byte differences** (`2,424 / 2,424` non-relocation bytes equal; `2,441 / 2,640` = `92.46%` raw-equal bytes; `54` four-byte relocation sites = `216` relocation bytes; `0` psABI relaxations; `0` overlaps with existing `research/byte-windows.json`):

| Window ID | `.text` FDE range | Bytes | Raw-equal | Reloc sites (B) | Non-reloc diffs | Lead / role (inferred) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-i3908-b1-assets-2891cb0` | `0x2891cb0..0x2891df6` | 326 | 288 | 10 (40) | 0 | `l1/src/qtys` `apply_relative_diff` (`checked_mul` -> `.max(1)` / `u64::MAX`, SpotMeta CGU) |
| `node115-i3908-b1-assets-2891e00` | `0x2891e00..0x2891f46` | 326 | 289 | 10 (40) | 0 | `l1/src/qtys` `apply_relative_diff` (`checked_mul` -> `.max(1)` / `u64::MAX`, PerpMeta CGU) |
| `node115-i3908-b1-assets-3c49220` | `0x3c49220..0x3c49351` | 305 | 295 | 3 (12) | 0 | `l1/src/spot_meta.rs` `Map<Token, u64>` (`+0x288`) lookup + fallback + `< u64::MAX / 100` guard |
| `node115-i3908-b1-assets-3c49540` | `0x3c49540..0x3c496fe` | 446 | 440 | 2 (8) | 0 | `l1/src/spot_meta.rs` `Map<[u8; 16], Token>` (`+0x268`) lookup -> `Result<Token, L1Err>` (`0x1a2`/`0xfa`) |
| `node115-i3908-b1-assets-3c4a040` | `0x3c4a040..0x3c4a18b` | 331 | 312 | 5 (20) | 0 | `l1/src/spot_meta.rs` quote-token (`spot_infos[spot].tokens[1]`) `Map<Token, u64>` (`+0x288`) lookup |
| `node115-i3908-b1-assets-3d4e450` | `0x3d4e450..0x3d4e558` | 264 | 249 | 4 (16) | 0 | `l1/src/spot_meta.rs` base-token (`spot_infos[spot].tokens[0]`) class via `Set<Token>` (`+0x2e8`) + fallback (`0`/`1`/`2`) |
| `node115-i3908-b1-assets-5a00e70` | `0x5a00e70..0x5a00fb1` | 321 | 284 | 10 (40) | 0 | `l1/src/qtys` `apply_relative_diff` (`saturating_mul(divisor).max(1)`, PerpMeta CGU) |
| `node115-i3908-b1-assets-5a00fc0` | `0x5a00fc0..0x5a01101` | 321 | 284 | 10 (40) | 0 | `l1/src/qtys` `apply_relative_diff` (`saturating_mul(divisor).max(1)`, SpotMeta CGU) |

## Inferences, modelling assumptions, and remaining gaps

- **Inferred names/types**: `SpotMeta`, `SpotInfo`, `TokenSideTable`, `L1Err`, `Map`, `Set`, and method names are inferred from observed struct field offsets (`+0x00` `spot_infos` 32 B stride, `+0x48` side table, `+0x268` `Map<[u8; 16], usize>`, `+0x288` `Map<usize, u64>`, `+0x2e8` `Set<usize>`), panic `Location` anchors (`l1/src/spot_meta.rs:590:25`), `L1Err` size/tag/niche (`0x70` B, `u16` tag, `Ok = 0x1a2`, `Err = 0xfa`), and `.rodata` float constants (`1.0`, `u64::MAX as f64`).
- **Callee boundaries**: Out-of-line local callees (`0x434f660`, `0x3c201e0`, `0x5a01110`, `0x5a01310`, `0x2891f50`, `0x2892150`), GOT-called fallbacks (`0x64e7168`, `0x64e4ec8`), and `round@plt` are modelled only at their ABI/relocation boundary (`pub(crate)` for direct `PLT32` calls, `pub` for GOT calls). Helper bodies, relocation target placements, and remaining unmatched `assets` FDEs (including `0x3c43150`, `0x41c57f0`, `px_divisor` callees, and `wire_to_px` twins) are tracked for subsequent batches.
- **No captured binary execution**: Static ELF parsing and offline compilation only.

## Negative and corruption controls

Implemented in `tests/test_assets_i3908_spot_meta_and_px_diff_115.py`:
- `test_corrupted_non_relocation_byte_fails`: flipping one non-relocation byte in every window (even after re-signing `body_sha256` and `bodies_bin_sha256`) causes `census.verify()` to raise `ValueError`.
- `test_shifted_fde_bounds_fail`: shifting a window `start` by `+1` fails the exact `.eh_frame` FDE extent check.
- `test_staged_byte_progress_load_coverage`: stages the delta into an in-memory/temp copy of `research/byte-windows.json` and runs `tools/byte_progress.py::load_coverage` to confirm all 8 windows pass full repository schema, hash-pin, and comparison validation.

## Offline replay

```bash
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-004-i3908-spot-meta-and-px-diff
python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_assets_i3908_spot_meta_and_px_diff_115.py
```

Raw offline build and verification results are captured in [offline.log](offline.log).

## Operand content (2026-12-19)

The operand-content audit (tools/operand_audit_115.py) checks the constants, strings, statics and panic locations behind each relocation of the 4 registry windows whose evidence is this README. 0x3c4a040 and 0x3d4e450 reported the spot index at harness lines 85 and 118, while node 115 reports l1/src/spot_meta.rs:590:25. Both now index through SpotMeta::spot, which sits on line 590 as in batch 2. The lines between are not recovered. After the change all 4 audited windows pass, and census.py --verify --rebuild still verifies all 8 FDEs with bodies.bin unchanged. The log is at the end of offline.log. Byte counts are unchanged.

