# RE-007-i3916-risk-relocations-wave1

Strictly zero-peeking explicit-symbol relocation placement wave (Wave 1) for **46** registered first-party `risk` (Issue `#3916`) windows in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **46** registered `risk` windows (`29,583 B` total) carrying explicit compiler relocation symbols.
- Places **`374 / 629`** relocations (`255` remaining, `0` non-reloc diffs) strictly from pure ELF dynamic tables and strictly disjoint registered `foundation` windows (`component == "foundation"`):
  - Pure ELF `.plt` / `.rela.plt` stubs (`_Unwind_Resume`) and `.rela.dyn` dynsym GOT slots (`memcpy`, etc.).
  - Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots pointing to disjoint `foundation` windows (`_rjem_malloc`, `_rjem_sdallocx`, `handle_error`, `handle_alloc_error`, `panic_in_cleanup`, `panic_bounds_check`, `panic_const_add_overflow`, `panic_const_sub_overflow`, `unwrap_failed`, `core::panicking::panic`, `serde_json::Error::syntax`).
  - Explicit-symbol direct calls (`kind == 4`) to disjoint registered `foundation` windows selected solely by `(symbol_rule, caller_cgu_band)` (`< 0x3500000` vs `>= 0x3500000`): `RawVecInner::reserve::do_reserve_and_handle`, `rmp::encode::{write_str, write_uint, write_map_len, write_array_len}`, `serde_core::ser::SerializeMap::serialize_entry`, `serde_json::ser::Compound`, `user_state_lookup`, and `ring_search`.
- Raises raw-equal bytes from `27,223 B` to **`28,630 / 29,583 B` (`96.78%`, `+1,407 B` net raw-equal gain)** and upgrades **`2` windows to `100.00%` raw-equal** (`0` remaining relocations).
- **Zero-peeking discipline**: Target `.text` bytes inside `risk` windows are NEVER read during placement; they are consulted only post-placement for `byte_progress.compare` and negative controls (`374/374` `+8 B` shift rejected, `46/46` 1-bit flip rejected, `46/46` `+1 B` VA shift rejected, `46/46` reversibility verified).
- **Post-promotion idempotent**: `previous.json` pins the prior source windows and relocations so `rebuild.py --check` and the test suite pass identically before and after sharded registry promotion.

## Replay

```sh
python3 -B -O research/work-items/RE-007-i3916-risk-relocations-wave1/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_risk_i3916_relocations_wave1_115.py
```
