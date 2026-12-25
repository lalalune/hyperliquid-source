# RE-001-i3925-vaults-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `vaults` (#3925)
- **Zero-peeking invariants:** `target_text_reads_during_prediction = 0`, `disjoint_witness_count = 200`, `witness_target_overlap = 0`
- **Yield:** `24` upgraded `vaults` windows (`65,458 B` span), `66` relocations placed (`0` mismatches, `0` non-relocation diffs), `61,310 -> 61,563 B` (**`+253 B`** raw-equal, `94.05%`), `+0` newly `100.00%` raw-equal, `1,052` surviving relocations.
- **Placed binary SHA-256:** `a2dc961c297efe79ee2a4c2db756ac5fa41a55a39c19958cd790fa60881b853d`
- **By rule:** `{"ctx10_6_pg_ge10": 5, "ctx12_8_pg_ge5": 2, "ctx16_12_pg_ge3": 2, "elf_got_sym": 3, "elf_plt_sym": 9, "non_s6_sym_ge10": 32, "tail12_pg_ge15": 5, "tail16_pg_ge10": 5, "tmpl_plt": 3}`
- **Negative controls (5/5 verified):** `truncation=rejected, va_plus_1_shift=rejected, tva_plus_4_perturb=rejected, non_reloc_bitflip=rejected, reversibility=verified`

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-001-i3925-vaults-relocations-wave3/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_vaults_i3925_relocations_wave3_115.py
```
