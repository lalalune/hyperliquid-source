# RE-010-i3919-exchange-relocations-wave1

Strictly zero-peeking pure-ELF relocation placement wave (Wave 1) for **17** registered first-party `exchange` (Issue `#3919`) windows backed by `RE-001-node115-upper-twins-ev/bodies.bin` in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **17** registered `exchange` windows (`3,062 B` total).
- Places **`87 / 87`** relocations (`0` remaining, `0` non-reloc diffs) strictly from pure ELF dynamic tables and strictly disjoint registered `foundation` windows (`component == "foundation"`):
  - `.plt` / `.rela.plt` stub: `_Unwind_Resume` (`6` sites)
  - `.rela.dyn` dynsym GOT: `memcpy` (`17` sites)
  - Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots to disjoint `foundation` windows: `_rjem_malloc` (`node115-native-w3-tls-0315`, `17` sites), `_rjem_sdallocx` (`node115-native-w3-tls-0320`, `30` sites), `alloc::raw_vec::handle_error` (`node115-std-141e264`, `17` sites).
- Upgrades **all `17 / 17` windows (`3,062 / 3,062 B`) to `100.00%` raw-equal** (`+348 B` net raw-equal gain, `2,714 -> 3,062 B`).
- **Zero-peeking discipline**: Target `.text` bytes inside `exchange` windows are NEVER read during placement; they are consulted only post-placement for `byte_progress.compare` and negative controls (`87/87` `+8 B` shift rejected, `17/17` 1-bit flip rejected, `17/17` `+1 B` VA shift rejected, `17/17` reversibility verified).
- **Post-promotion idempotent**: `previous.json` pins the prior source windows and relocations so `rebuild.py --check` and the test suite pass identically before and after sharded registry promotion.

## Replay

```sh
python3 -B -O research/work-items/RE-010-i3919-exchange-relocations-wave1/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_exchange_i3919_relocations_wave1_115.py
```
