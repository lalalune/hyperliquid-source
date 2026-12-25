# RE-002 #11363 · Forward-predicted Rust `.rela.dyn` `R_X86_64_RELATIVE` records (Wave 2)

- **Component ID**: `RE-002` (whole-ELF non-`.text` sections, issue #11363, parent #3929).
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (offline/locked builds with `-C save-temps`, `-Clink-arg=-Wl,--emit-relocs`, and `--remap-path-prefix` matching `#115` `z_vendor/*`).
- **License**: MIT. No captured binary was executed; no component gate was flipped.

## Method (zero Node #115 `.rela.dyn` input)

`predict.py` predicts complete 24-byte `Elf64_Rela` (`R_X86_64_RELATIVE`, `r_info = 8`) records strictly forward from `44` compiled post-ThinLTO `.o` harness builds and `11` optimized `--emit-relocs` probe ELFs (`http-stack`, `tracing-cycles`, `chrono`, `json-locations`, `hl-node`, `tracing-yield`, `http-locations`), without reading Node #115 `.rela.dyn` until final grading and materialization:

1. **Code-anchored engine (`.o` + sysroot):** Unique masked `.text` FDE matching with linker-relaxation masks (`GOTPCRELX`/`REX_GOTPCRELX`/`GOTTPOFF`/`TLSGD`/`TLSLD`), caller verification (`0` callee/`.rodata` contradictions), unrelaxed `.got -> .text`, and verified `PC32`/relaxed-`lea` anchoring of `.data.rel.ro`/`.data`/`.rodata`.
2. **Direct content-unique `.data.rel.ro` engine (`.o` + linked ELFs):** Unique aligned matches of high-entropy `.data.rel.ro` structs (`>= 4` non-reloc 8-byte words, `>= 3` nonzero, `>= 2` distinct nonzero; e.g. `tracing::Metadata`) and `24`-byte `core::panic::Location` records guarded by a same-file (`+/-32 KB`) / same-crate (`+/-16 KB`) `.data.rel.ro` spatial locality filter (`8` isolated candidates dropped), resolving `.rodata` pointers via unique literals and NUL-terminated `.rodata.str1.1` strings (`Location::file_as_c_str`).

## Result

- **2,555 / 2,555 (`100.00%`, `0` wrong, `0` missing)** net-new raw-equal `R_X86_64_RELATIVE` records (**+61,320 bytes** across **1,276** disjoint `.rela.dyn` windows, `0` overlaps with existing shards):
  - `linked-sym-str`: `1,063` (`25,512 B`)
  - `linked-loc`: `654` (`15,696 B`)
  - `.data.rel.ro->.rodata(str)`: `598` (`14,352 B`)
  - `.got->.text`: `109` (`2,616 B`)
  - `obj-direct-loc`: `70` (`1,680 B`)
  - `.data.rel.ro->.text`: `30` (`720 B`)
  - `obj-direct-str`: `25` (`600 B`)
  - `.data.rel.ro->.rodata(sec)`: `6` (`144 B`)
- **432** additional predictions matched already-covered `.rela.dyn` records (`100%` agreement).

## Reproduce & verify (offline, zero compiler required)

```sh
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w2/predict.py --check
python3 -O -B research/work-items/RE-002-i11363-rela-dyn-rust-forward-w2/predict.py --self-test
(cd research/work-items/RE-002-i11363-rela-dyn-rust-forward-w2 && sha256sum -c MANIFEST.sha256)
python3 -O -B -m unittest -v tests/test_i11363_rela_dyn_rust_forward_w2_115.py
python3 -O -B tools/byte_window_overlaps.py
```
