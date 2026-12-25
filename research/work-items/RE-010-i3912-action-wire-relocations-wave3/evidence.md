# RE-010-i3912-action-wire-relocations-wave3

- **Target:** Linux x86-64 `hl-node-115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `action-wire` (#3912)
- **Zero-peeking proof:** `target_text_reads_during_prediction = 0`, `2957` strictly disjoint non-S4 held-out witnesses (`witness_vas ∩ target_vas == ∅`).
- **Yield:**
  - Upgraded windows: `1391` (`2,605,230 B` span)
  - Relocations placed: `2,860` (`0` mismatches; surviving relocations: `52,931`)
  - Raw-equal bytes: `2,396,999 -> 2,408,196` (**`+11,197 B`**, `92.44%` raw-equal)
  - Newly `100.00%` raw-equal windows: `10`
  - Non-relocation diffs: `0`
  - By rule: `{"ctx10_6_plt_glob_ge15": 695, "ctx12_8_ge10": 1882, "non_s4_sym_ge10": 159, "tail16_plt_glob_ge20": 124}`
  - `placed.bin` SHA-256: `443f15e9d1a8932c0bab3816755f6942c26940fb0809510d39df29c22dc4679c`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`.
- **Reproducibility:** `python3 -O -B research/work-items/RE-010-i3912-action-wire-relocations-wave3/rebuild.py --check --double-build`
