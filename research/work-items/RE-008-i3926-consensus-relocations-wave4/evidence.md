# RE-008-i3926-consensus-relocations-wave4

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `consensus` (#3926)
- **Zero-peeking audit:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 2299`, `target_window_count = 353`, `witness_target_overlap = 0`

## Summary

- **Upgraded windows:** `353` (`222,317` total span bytes)
- **Placed relocations:** `866` (`0` mismatches, `100.00%` precision; `3,944` surviving)
- **Raw-equal progress:** `204,666` -> `207,893` / `222,317` B (`93.51%`, **`+3,227 B`** net-new raw-equal, **`+13`** newly `100.00%` raw-equal windows)
- **`placed.bin` SHA-256:** `7eb52ed6a688b973a3a469cabe148bd3a4a86425354a559c2e61d545c9dd83a0`
- **By rule:** `{"ctx10_6_plt_glob_ge15": 1, "ctx12_8_ge10": 172, "ctx16_text_ge15": 10, "elf_got_dyn": 62, "elf_plt": 66, "non_s3_mono_ge2": 173, "non_s3_sym_ge10": 128, "tail16_plt_glob_ge20": 128, "tmpl_got_rel_runtime": 80, "tmpl_plt": 44, "tmpl_text_ge3": 2}`
- **Negative controls (`5/5`):** `truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility` — all verified.

## Reproducibility

Run `python3 -B -O research/work-items/RE-008-i3926-consensus-relocations-wave4/rebuild.py --check --double-build` and `python3 -B -O -m unittest tests/test_consensus_i3926_relocations_wave4_115.py`. Pre-promotion and post-promotion idempotence is guaranteed via `tests/replaced_rows.py` (`ReplacedRows`).
