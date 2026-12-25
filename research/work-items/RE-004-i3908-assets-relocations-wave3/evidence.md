# RE-004-i3908-assets-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `assets` (#3908)
- **Zero-peeking invariants:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 943`, `witness_target_overlap = 0`
- **Yield:** `388` upgraded `assets` windows (`872,248 B` span), `1,215` relocations placed (`0` mismatches, `0` non-relocation diffs), `816,358 -> 820,868 B` (**`+4,510 B`** raw-equal, `94.11%`), `+3` newly `100.00%` raw-equal, `14,062` surviving relocations.
- **Placed binary SHA-256:** `f6ee4b0228d190aaed56dc1f18b7781002aedeb77b33864b30c97decb48b05cb`
- **By rule:** `{"ctx10_6_pg_ge10": 100, "ctx12_8_pg_ge5": 19, "ctx16_12_pg_ge3": 22, "ctx8_4_pg_ge15": 11, "elf_got_sym": 66, "elf_plt_sym": 159, "non_s6_sym_ge10": 751, "tail12_pg_ge15": 38, "tail16_pg_ge10": 40, "tmpl_glob_dat": 5, "tmpl_plt": 4}`
- **Negative controls (5/5 verified):** `truncation=rejected, va_plus_1_shift=rejected, tva_plus_4_perturb=rejected, non_reloc_bitflip=rejected, reversibility=verified`

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-004-i3908-assets-relocations-wave3/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_assets_i3908_relocations_wave3_115.py
```
