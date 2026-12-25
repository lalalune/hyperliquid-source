# RE-010-i3914-l1-shared-relocations-wave3

- **Target:** Linux x86-64 `hl-node-115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `l1-shared` (#3914)
- **Zero-peeking proof:** `target_text_reads_during_prediction = 0`, `727` strictly disjoint non-S4 held-out witnesses (`witness_vas ∩ target_vas == ∅`).
- **Yield:**
  - Upgraded windows: `102` (`229,417 B` span)
  - Relocations placed: `187` (`0` mismatches; surviving relocations: `3,487`)
  - Raw-equal bytes: `215,657 -> 216,402` (**`+745 B`**, `94.33%` raw-equal)
  - Newly `100.00%` raw-equal windows: `0`
  - Non-relocation diffs: `0`
  - By rule: `{"ctx10_6_plt_glob_ge15": 67, "ctx12_8_ge10": 107, "tail16_plt_glob_ge20": 13}`
  - `placed.bin` SHA-256: `c3fa142265a3f2becfdd0a754992013d04184136104f6cc17ae6fab5d7eb079e`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`.
- **Reproducibility:** `python3 -O -B research/work-items/RE-010-i3914-l1-shared-relocations-wave3/rebuild.py --check --double-build`
