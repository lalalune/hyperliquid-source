# RE-002 #11363 · Forward-predicted Rust `.rela.dyn` `R_X86_64_RELATIVE` records (Wave 4)

- **Component ID**: `RE-002` (whole-ELF non-`.text` data sections, issue #11363, parent #3929).
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (ThinLTO `-C overflow-checks=on -C opt-level=3 -C codegen-units=64 -C link-arg=-Wl,--emit-relocs` exact-version vendored probe ELFs and `.rlib` archives).
- **Claim status**: observation (forward-predicted `.rela.dyn` `R_X86_64_RELATIVE` records from compiled Rust objects with zero Node #115 `.rela.dyn` input prior to final comparison; 100% raw-equal, 0 wrong, 0 missing, 0 overlaps). No captured binary was executed; no gate was flipped.

## Method (zero Node #115 `.rela.dyn` input)

`predict.py` scans exact-version vendored probe ELFs (`vendor-loc-probe`, `revm-loc-probe`, `extra-vendor-probe` covering pinned `alloy-trie`, `revm 41.0.0`, `url`, `k256`, `ruint`, `clap`, `rust_decimal`, `aurora-engine-modexp`, `idna`, `rayon`, `rayon-core`, `curve25519-dalek-ng`, `blake3`, `lz4_flex`, `sysinfo`, `crossbeam`, `hashbrown-0.16.1`, `ark-ff`/`ark-ec`, `openssl`, `icu_*`, `tokio`, `bytes`, `textwrap`, `mime`, `tiny-keccak`, `arc-swap`) plus their `.rlib` archives and cross-crate reference ELFs:

1. **`core::panic::Location` (`loc16-h1`, `loc16-h2`, `loc16-h3+`)**: Anchors 24-byte `Location` structs via unique `(len, line, col)` signatures with same-file/same-crate spatial locality (`h1`, `h2`) and cross-crate collision guard (`h3+`), resolving file pointers via unique NUL-terminated `.rodata.str1.1` or unique `.rodata`.
2. **`tracing::Metadata` (`meta-name`, `meta-target`, `meta-mod`, `meta-file`)**: Whole-struct conflict exclusion + `+/-16 KB` same-file locality for multi-hit signatures and CGU-local non-NUL `.rodata` resolution.
3. **Linked-ELF Code-Anchored Engine (`elf-got->.text(1A/1B)`)**: Matches `.text` functions via linker-relaxation masks (`1A`) and unique-`.rodata` PC32 disambiguation (`1B`), verifies callers via `PLT32` callees (zero contradictions), and predicts unrelaxed `.got -> .text` slots.

## Result

- **Total forward predictions verified against Node #115 `.rela.dyn`**: `7,196 / 7,196` (`100.00%`, `0` wrong, `0` missing, `0` conflicted; `5,782` already covered by earlier shards).
- **Net-new registered**: **`1,414` `R_X86_64_RELATIVE` records (`33,936 B`)** across **`355` disjoint `.rela.dyn` windows** in `research/data-windows/i11363-rela-dyn-rust-forward-w4.json` (`rela.bin` SHA-256 `5fd3d385e727488f1f1fa0787dd90c173de408ea2ab0792084255937d5d9333c`).

| Engine / Kind | Net-new records | Bytes |
| --- | ---: | ---: |
| `loc16-h1` | 730 | 17,520 |
| `loc16-h3+` | 534 | 12,816 |
| `loc16-h2` | 44 | 1,056 |
| `meta-name` | 22 | 528 |
| `meta-target` | 22 | 528 |
| `meta-mod` | 22 | 528 |
| `meta-file` | 22 | 528 |
| `elf-got->.text(1A)` | 17 | 408 |
| `elf-got->.text(1B)` | 1 | 24 |
| **Total** | **1,414** | **33,936** |

## Reproduce & verify (offline, zero compiler required)

```sh
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4/predict.py --check
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4/predict.py --self-test
(cd research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4 && sha256sum -c MANIFEST.sha256)
python3 -O -B -m unittest -v tests/test_i11363_rela_dyn_rust_forward_w4_115.py
python3 -O -B tools/byte_window_overlaps.py
```
