# RE-011-i3917-bridge-relocations-wave1

Strictly zero-peeking relocation placement wave (Wave 1) upgrading registered first-party `bridge` (`#3917`) windows in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Methodology

Every placed relocation is predicted strictly without reading target `.text` bytes or any `observed_destination`/`destination` field from prior relocation records:

- **Pure ELF `.plt`/`.rela.plt`:** `_Unwind_Resume@plt`.
- **Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT`:** `memcpy`, `memmove`, `memcmp`.
- **Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots to disjoint `foundation` windows:** jemalloc (`_rjem_malloc`, `_rjem_sdallocx`), Rust stdlib panic/fmt/once/alloc handlers, `impl_serde::serialize::to_hex_raw`, and `driftsort_main`.
- **Explicit symbol-matched direct `R_X86_64_PLT32` calls to disjoint `foundation` windows:** `rmp::encode::{write_str, write_array_len, write_map_len}`, `btree::map::{IntoIter, VacantEntry, Drop}`, `RawVecInner::do_reserve_and_handle`.

Post-promotion idempotency is preserved by snapshotting the sanitized pre-upgrade source metadata in `previous.json` and checking every upgraded window against `byte_progress.compare`, four negative controls (`+8B` relocation shift, 1-bit flip, `+1B` VA shift, reversibility), `--double-build` determinism, and staged `byte_progress.load_coverage`.

## Verification

```bash
python3 -O -B research/work-items/RE-011-i3917-bridge-relocations-wave1/rebuild.py --check --double-build
python3 -O -B -m unittest -v tests/test_bridge_i3917_relocations_wave1_115.py
```
