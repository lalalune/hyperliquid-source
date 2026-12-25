# RE-001-i3913-fees-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `fees` (#3913)
- **Zero-peeking invariants:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 462`, `witness_target_overlap = 0`
- **Yield:** `244` upgraded `fees` windows (`569,863 B` span), `1,280` relocations placed (`0` mismatches, `0` non-relocation diffs), `534,738 -> 539,703 B` (**`+4,965 B`** raw-equal, `94.71%`), `+1` newly `100.00%` raw-equal, `8,252` surviving relocations.
- **Placed binary SHA-256:** `b784a7b8b6f8aacb6820808400ff82bd1f536de11d26233fbc33307137d9e915`
- **By rule:** `{"ctx10_6_pg_ge10": 52, "ctx12_8_pg_ge5": 3, "ctx16_12_pg_ge3": 28, "ctx8_4_pg_ge15": 2, "elf_got_sym": 144, "elf_plt_sym": 124, "non_s6_sym_ge10": 884, "tail12_pg_ge15": 17, "tail16_pg_ge10": 22, "tmpl_plt": 4}`
- **Negative controls (5/5 verified):** `truncation=rejected, va_plus_1_shift=rejected, tva_plus_4_perturb=rejected, non_reloc_bitflip=rejected, reversibility=verified`

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-001-i3913-fees-relocations-wave3/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_fees_i3913_relocations_wave3_115.py
```
