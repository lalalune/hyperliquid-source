# RE-010-i3924-action-dispatch-relocations-wave3

- **Target:** Linux x86-64 `hl-node-115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `action-dispatch` (#3924)
- **Zero-peeking proof:** `target_text_reads_during_prediction = 0`, `250` strictly disjoint non-S4 held-out witnesses (`witness_vas ∩ target_vas == ∅`).
- **Yield:**
  - Upgraded windows: `88` (`96,403 B` span)
  - Relocations placed: `284` (`0` mismatches; surviving relocations: `835`)
  - Raw-equal bytes: `92,496 -> 93,489` (**`+993 B`**, `96.98%` raw-equal)
  - Newly `100.00%` raw-equal windows: `1`
  - Non-relocation diffs: `0`
  - By rule: `{"ctx10_6_plt_glob_ge15": 7, "ctx12_8_ge10": 19, "non_s4_sym_ge10": 254, "tail16_plt_glob_ge20": 4}`
  - `placed.bin` SHA-256: `d95149781e2809a2a82a80a4800152cf8f188b4dbef1435bedeed1b98ce2bc62`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`.
- **Reproducibility:** `python3 -O -B research/work-items/RE-010-i3924-action-dispatch-relocations-wave3/rebuild.py --check --double-build`
