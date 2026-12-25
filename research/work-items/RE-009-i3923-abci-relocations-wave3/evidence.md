# RE-009-i3923-abci-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `abci` (#3923)
- **Zero-peeking audit:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 3073`, `target_window_count = 395`, `witness_target_overlap = 0`

## Summary

- **Upgraded windows:** `395` (`337,372` total span bytes)
- **Placed relocations:** `938` (`0` mismatches, `100.00%` precision; `5,719` surviving)
- **Raw-equal progress:** `312,976` -> `316,499` / `337,372` B (`93.81%`, **`+3,523 B`** net-new raw-equal, **`+2`** newly `100.00%` raw-equal windows)
- **`placed.bin` SHA-256:** `eaa29226e5722c7a92b0fe33e26b3e4da1cf841aedaaaee16679c2f8a28a2fae`
- **By rule:** `{"ctx10_6_plt_glob_ge15": 12, "ctx12_8_ge10": 364, "ctx16_text_ge15": 1, "elf_got_dyn": 19, "elf_plt": 70, "non_s3_mono_ge2": 135, "non_s3_sym_ge10": 156, "tail16_plt_glob_ge20": 152, "tmpl_got_glob_dat": 2, "tmpl_got_rel_runtime": 17, "tmpl_plt": 8, "tmpl_text_ge3": 2}`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility` — all verified.

## Reproducibility

Run `python3 -B -O research/work-items/RE-009-i3923-abci-relocations-wave3/rebuild.py --check --double-build` and `python3 -B -O -m unittest tests/test_abci_i3923_relocations_wave3_115.py`. Pre-promotion and post-promotion idempotence is guaranteed via `tests/replaced_rows.py` (`ReplacedRows`).
