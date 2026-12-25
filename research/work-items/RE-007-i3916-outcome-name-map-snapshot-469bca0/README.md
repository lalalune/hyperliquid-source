# RE-007 #3916: Node #115 `risk` Named `L1Map` Snapshot (`0x469bca0..0x469be20`, 384 B, 100.00% Raw-Equal)

## Target Binding
- **Target artifact**: `artifacts/node/115/hl-node` (Linux x86-64 Node `#115`)
- **SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue**: `risk` (`#3916`)
- **Complete `.eh_frame` FDE**: `0x469bca0..0x469be20` (`384 B`, LSDA `0x3469cc`, zero live overlaps)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, `#![deny(warnings)]`, `tikv-jemallocator = "=0.6.0"` 100% repo-vendored)

## Established Semantics
Reconstructs `snapshot_named_map(&NamedMapRow) -> NamedMapSnapshot`:
1. Clones `row.name: String` (`+0x00`) via jemalloc (`_rjem_malloc` + `memcpy`, calling `alloc::raw_vec::handle_error` on OOM and freeing via `_rjem_sdallocx` + `_Unwind_Resume` if the subsequent collection unwinds).
2. Iterates `row.entries: L1Map<u64, ([u64; 3], u8)>` (`+0x18`, ring-or-tree map with `VecDeque` first and `BTreeMap` in the `0x8000_0000_0000_0000` capacity niche) and collects `(*k, v.1)` into `Vec<(u64, u8)>` via the shared `SpecFromIterNested::from_iter` monomorphization (`0x3d6e6b0`).

## Strictly Zero-Peeking Relocation Closure (`6/6` Placed -> `384/384 B = 100.00%` Raw-Equal)
All 6 relocations are resolved with **zero reads of target `risk` `.text`** (`target_text_reads_during_prediction == 0`), using only ELF dynamic tables (`.rela.plt`, `.rela.dyn`, `.dynsym`, `.dynstr`, `.got`, `.plt`) and strictly non-`risk` `foundation` registered anchors:
- `+0x26` (`R_X86_64_GOTPCREL`, `_rjem_malloc`): `node115-native-w3-tls-0315` (`0x6355830`) -> `.got` `0x64df480`
- `+0x41` (`R_X86_64_GOTPCREL`, `memcpy`): `.rela.dyn` `R_X86_64_GLOB_DAT` `0x64df508`
- `+0x121` (`R_X86_64_PLT32`, `Vec<(u64, u8)>::from_iter`): `node115-node115-map-iter-collectors-3d6e6b0` (`0x3d6e6b0`)
- `+0x15e` (`R_X86_64_GOTPCREL`, `alloc::raw_vec::handle_error`): `node115-std-141e264` (`0x141e264`) -> `.got` `0x64df498`
- `+0x174` (`R_X86_64_GOTPCREL`, `_rjem_sdallocx`): `node115-native-w3-tls-0320` (`0x635de30`) -> `.got` `0x64df4a0`
- `+0x17c` (`R_X86_64_PLT32`, `_Unwind_Resume`): `.rela.plt` `.plt` `0x63f0a50`

Result: **`384 / 384 B (100.00%)` raw-equal**, **`0` surviving relocations**, **`0` non-reloc diffs**.

## Verification
```bash
python3 -B -O research/work-items/RE-007-i3916-outcome-name-map-snapshot-469bca0/verify.py --check --controls
python3 -B -O research/work-items/RE-007-i3916-outcome-name-map-snapshot-469bca0/verify.py --rebuild --controls --double-build
python3 -B -O -m unittest -v tests.test_risk_i3916_outcome_name_map_snapshot_469bca0_115
```
`--rebuild` is strictly read-only by default (leaving all tracked files untouched); pass `--rebuild --write` only to regenerate committed artifacts.
