# RE-009-i3928-staking-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `staking` (#3928)
- **Zero-peeking audit:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 1416`, `target_window_count = 131`, `witness_target_overlap = 0`

## Summary

- **Upgraded windows:** `131` (`313,824` total span bytes)
- **Placed relocations:** `541` (`0` mismatches, `100.00%` precision; `5,711` surviving)
- **Raw-equal progress:** `290,170` -> `292,326` / `313,824` B (`93.15%`, **`+2,156 B`** net-new raw-equal, **`+2`** newly `100.00%` raw-equal windows)
- **`placed.bin` SHA-256:** `6abf5b24b15b3fe58b7485ed6f0b8abc23acc218629e15ec3b3279aac57992ba`
- **By rule:** `{"ctx10_6_plt_glob_ge15": 15, "ctx12_8_ge10": 104, "ctx16_text_ge15": 1, "elf_got_dyn": 12, "elf_plt": 53, "non_s3_mono_ge2": 160, "non_s3_sym_ge10": 151, "tail16_plt_glob_ge20": 45}`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility` — all verified.

## Reproducibility

Run `python3 -B -O research/work-items/RE-009-i3928-staking-relocations-wave3/rebuild.py --check --double-build` and `python3 -B -O -m unittest tests/test_staking_i3928_relocations_wave3_115.py`. Pre-promotion and post-promotion idempotence is guaranteed via `tests/replaced_rows.py` (`ReplacedRows`).
