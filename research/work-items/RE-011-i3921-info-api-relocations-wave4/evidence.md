# RE-011-i3921-info-api-relocations-wave4

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `info-api` (#3921)
- **Zero-Peeking Proof:** `target_text_reads_during_prediction = 0`, `witness_target_overlap = 0`, `distinct_witness_windows = 1149` (strictly disjoint non-S7 witnesses, `component not in {"evm", "info-api", "evm-rpc"}`), `distinct_rules = 84`.

## Summary

- **Upgraded windows:** `142` (`145,235` B total span)
- **Placed relocations:** `440` (`0` mismatches, `0` non-relocation diffs)
- **Surviving relocations:** `1,999`
- **Net-new raw-equal gain:** `+1,756` B (`135,929` -> `137,685` / `145,235` B = `94.8%`)
- **Newly 100.00% raw-equal windows:** `6`
- **`placed.bin` SHA-256:** `49df4bdf71f32fe5a1226f6d59b13f68dca50c3cc249f9fc0e73f81072a9bfd4`

## Rule Breakdown

- `ctx10_6_got_ge60`: `9`
- `ctx10_6_plt_ge15`: `2`
- `ctx12_8_gdat_ge3`: `1`
- `ctx12_8_got_ge60`: `22`
- `ctx12_8_plt_ge3`: `3`
- `ctx8_4_got_ge60`: `5`
- `ctx8_4_plt_ge40`: `2`
- `elf_plt`: `3`
- `fam_got_ge5`: `13`
- `non_s7_sym_got_ge3`: `294`
- `non_s7_sym_text_ge12`: `27`
- `tail12_plt_ge10`: `4`
- `tail16_got_ge3`: `21`
- `tail16_plt_ge3`: `30`
- `tmpl_got_ge1`: `4`

## Negative Controls

All 5 automated negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`) passed inside `rebuild.py`.

## Reproduction

```bash
python3 -B research/work-items/RE-011-i3921-info-api-relocations-wave4/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_info_api_i3921_relocations_wave4_115.py
```
