# RE-010-i3919-exchange-relocations-wave2

Zero-peeking independent relocation placement wave for registered Linux x86-64 node `#115` `exchange` windows (Issue `#3919`, Wave 2), covering `serialize-field-pretty`, `begin-block-drops-wave{2,3,4}`, `begin-block-l1map-collect`, and `stake-cleanup`.

- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Zero-peeking placement rules** (`0` target `.text` reads before freezing placements):
  1. Pure ELF `.plt`/`.plt.sec` -> `.rela.plt` (`_Unwind_Resume`).
  2. Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` unique GOT -> disjoint registered `foundation` windows (`_rjem_malloc`, `_rjem_sdallocx`, `handle_error`, `panic`, `panic_in_cleanup`, `panic_const_add_overflow`, `panic_const_sub_overflow`, `serde_json::Error::syntax`, `driftsort_main`).
  3. Caller CGU-band (`< 0x3500000` vs `>= 0x3500000`) -> disjoint registered `foundation` windows (`serialize_key`, `do_reserve`).
- **Verification**: `python3 -B -O research/work-items/RE-010-i3919-exchange-relocations-wave2/rebuild.py --check --double-build` and `python3 -B -O -m unittest -v tests/test_exchange_i3919_relocations_wave2_115.py`.
