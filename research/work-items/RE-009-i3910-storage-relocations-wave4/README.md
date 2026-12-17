# RE-009-i3910-storage-relocations-wave4

Independent zero-peeking relocation placement (Wave 4) upgrading **146 registered first-party `storage` (#3910) windows (`64,923 B`)** in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Upgraded windows:** `146 / 146` registered first-party `storage` windows (`64,923 B`), strictly disjoint from Wave 3 (`RE-009-i3910-storage-relocations-wave3`).
- **Zero-peeking placements:** `898 / 1,645` relocations placed with **`0` mismatches (`100.00%` precision)**:
  - `got_witness_exact`: `698` (`R_X86_64_GOTPCREL*` targeting a unique `#115` `.rela.dyn` `R_X86_64_RELATIVE` GOT slot for a disjoint registered runtime/native/std/alloc symbol)
  - `plt_stub`: `104` (`R_X86_64_PLT32`/`PC32` targeting a `#115` ELF `.plt` stub parsed from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`)
  - `got_glob_dat`: `89` (`R_X86_64_GOTPCREL*` targeting a `#115` ELF `.rela.dyn` `R_X86_64_GLOB_DAT`/`R_X86_64_64` slot)
  - `call_witness_exact`: `7` (`R_X86_64_PLT32`/`PC32` targeting a unique disjoint registered non-generic symbol VA)
- **Raw-equal byte gain:** `58,764 -> 62,206 / 64,923 B` (**`+3,442` newly raw-equal bytes**, `95.82%` raw-equal).
- **Newly 100.00% raw-equal first-party `storage` windows:** **`31 / 146` (`2,823 B`)**.
- **Remaining masked relocations:** `747` (per-CGU monomorphized helpers, first-party global statics, and local `.rodata`/`.data.rel.ro` labels left untouched at their original compiled bytes).
- **Witness disjointness:** `53` strictly disjoint non-target registered witness windows (`witness_ids & target_ids == ∅`, `witness_vas & target_vas == ∅`).

## Zero-Peeking & Post-Promotion Guarantees

1. `place_window_zero_peeking()` never receives `#115` `.text` bytes; it takes only the pinned upstream compiled body, start VA, relocation offsets/kinds/addends, compiled ELF relocation symbol names (ignoring any address fields in upstream `bindings`/`references`), pure ELF dynamic/PLT/GOT metadata, and the `53` disjoint registered symbol witnesses.
2. All pre-promotion upstream `source`, `relocations`, and witness evidence files are hash-pinned in `inputs.json` so `rebuild.py --check`, `--rebuild`, and `--self-test` remain bit-identical before and after sharded registry promotion.
3. Verification runs 5 negative-control suites across every upgraded window (`146` truncation, `146x6 = 876` shifts, `146` 1-bit flips on newly unmasked relocation bytes, `146` `VA+1` displacement controls, and `146` byte-exact reversibility checks).

## Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-009-i3910-storage-relocations-wave4/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_storage_i3910_relocations_wave4_115.py
```
