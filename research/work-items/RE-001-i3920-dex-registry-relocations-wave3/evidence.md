# RE-001-i3920-dex-registry-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `dex-registry` (#3920)
- **Zero-peeking invariants:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 837`, `witness_target_overlap = 0`
- **Yield:** `319` upgraded `dex-registry` windows (`571,629 B` span), `996` relocations placed (`0` mismatches, `0` non-relocation diffs), `533,551 -> 537,261 B` (**`+3,710 B`** raw-equal, `93.99%`), `+1` newly `100.00%` raw-equal, `9,320` surviving relocations.
- **Placed binary SHA-256:** `d58635851b2af0f346c3e50bb3d4dc30efee96a959f544d82306707f78bc173d`
- **By rule:** `{"ctx10_6_pg_ge10": 109, "ctx12_8_pg_ge5": 9, "ctx16_12_pg_ge3": 20, "ctx8_4_pg_ge15": 11, "elf_got_sym": 68, "elf_plt_sym": 136, "non_s6_sym_ge10": 574, "tail12_pg_ge15": 31, "tail16_pg_ge10": 37, "tmpl_plt": 1}`
- **Negative controls (5/5 verified):** `truncation=rejected, va_plus_1_shift=rejected, tva_plus_4_perturb=rejected, non_reloc_bitflip=rejected, reversibility=verified`

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-001-i3920-dex-registry-relocations-wave3/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_dex_registry_i3920_relocations_wave3_115.py
```
