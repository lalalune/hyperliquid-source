# RE-002 #11363 · Forward-predicted Rust `.rela.dyn` `R_X86_64_RELATIVE` records (Wave 3)

- **Component ID**: `RE-002` (whole-ELF non-`.text` data sections, issue #11363, parent #3929).
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (ThinLTO `-C save-temps` `.o` builds + optimized `--emit-relocs` probe ELFs).
- **Claim status**: observation (forward-predicted `.rela.dyn` `R_X86_64_RELATIVE` records from compiled Rust objects with zero Node #115 `.rela.dyn` input prior to final comparison; 100% raw-equal, 0 wrong, 0 missing, 0 overlaps). No captured binary was executed; no gate was flipped.

## Method (zero Node #115 `.rela.dyn` input)

`predict.py` scans 44 compiled post-ThinLTO `.o` build directories and 13 optimized `--emit-relocs` probe ELFs using four strictly forward engines:

1. **Multi-copy `core::panic::Location` (`loc16-h3+`, `loc16-h2`)**: Anchors 24-byte `Location` structs via unique `(len, line, col)` signatures (`3 <= hits <= 200` multi-CGU inlined copies with a unique compiled `(file, rodata_va)`, and `hits == 2` guarded by `+/-32 KB` same-file or `+/-8 KB` same-crate locality from `hits == 1` anchors), resolving file pointers via unique NUL-terminated `.rodata.str1.1` or unique `.rodata`.
2. **`tracing::Metadata` (`meta-file`, `meta-target`, `meta-mod`, `meta-name`)**: Matches 120-byte `Metadata` signatures (7 zero reloc slots + non-reloc line/len/kind tuple) with whole-struct conflict exclusion and `+/-16 KB` same-file locality for multi-hit signatures, resolving string pointers via unique `.rodata` and non-NUL Rust `&str` CGU-local (`<= 4 KB` vs `>= 8 KB`) disambiguation relative to `name`.
3. **`tracing::DefaultCallsite <-> Metadata` (`dc->meta`, `meta->dc`)**: Anchors 24-byte `DefaultCallsite` structs in `.data` via verified `1A` `.text` callers (exact 24-byte match) and pairs them with uniquely anchored 120-byte `Metadata` structs in `.data.rel.ro`.
4. **Linked-ELF Code-Anchored Engine (`elf-got->.text`, `elf-dr->.text`)**: Matches `.text` functions via linker-relaxation masks (`1A`) and unique-`.rodata` PC32 disambiguation (`1B`), verifies callers via `PLT32` callees (zero contradictions), and predicts unrelaxed `.got -> .text` and PC32-anchored `.data.rel.ro -> .text` slots.

## Result

- **Total forward predictions verified against Node #115 `.rela.dyn`**: `8,099 / 8,099` (`100.00%`, `0` wrong, `0` missing, `2` conflicted dropped; `3,638` already covered by earlier shards).
- **Net-new registered**: **`4,461` `R_X86_64_RELATIVE` records (`107,064 B`)** across **`1,922` disjoint `.rela.dyn` windows** in `research/data-windows/i11363-rela-dyn-rust-forward-w3.json` (`rela.bin` SHA-256 `b7483635eb44540f081cf575d3658f69f3d409c0abc7fabc027cfc4726fea0f4`).

| Engine / Kind | Net-new records | Bytes |
| --- | ---: | ---: |
| `loc16-h3+` | 2,992 | 71,808 |
| `meta-file` | 520 | 12,480 |
| `meta-target` | 251 | 6,024 |
| `meta-mod` | 251 | 6,024 |
| `meta->dc` | 143 | 3,432 |
| `dc->meta` | 143 | 3,432 |
| `loc16-h2` | 81 | 1,944 |
| `elf-got->.text(1A)` | 37 | 888 |
| `meta-name` | 28 | 672 |
| `elf-dr->.text(1A)` | 6 | 144 |
| `elf-got->.text(1B)` | 6 | 144 |
| `elf-dr->.text(1B)` | 3 | 72 |
| **Total** | **4,461** | **107,064** |

## Reproduce & verify (offline, zero compiler required)

```sh
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3/predict.py --check
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3/predict.py --self-test
(cd research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3 && sha256sum -c MANIFEST.sha256)
python3 -O -B -m unittest -v tests/test_i11363_rela_dyn_rust_forward_w3_115.py
python3 -O -B tools/byte_window_overlaps.py
```
