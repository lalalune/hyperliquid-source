# RE-011-i3918-evm-relocations-wave3

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `evm` (#3918)
- **Zero-Peeking Proof:** `target_text_reads_during_prediction = 0`, `witness_target_overlap = 0`, `distinct_witness_windows = 2521` (strictly disjoint non-S7 witnesses, `component not in {"evm", "info-api", "evm-rpc"}`), `distinct_rules = 186`.

## Summary

- **Upgraded windows:** `327` (`572,046` B total span)
- **Placed relocations:** `936` (`0` mismatches, `0` non-relocation diffs)
- **Surviving relocations:** `9,349`
- **Net-new raw-equal gain:** `+3,693` B (`533,306` -> `536,999` / `572,046` B = `93.87%`)
- **Newly 100.00% raw-equal windows:** `3`
- **`placed.bin` SHA-256:** `bb172b2ea0ea0068e8f7fcb3d988d8d21089266da4b76d9f32ca1c7c2c2eb382`

## Rule Breakdown

- `ctx10_6_got_ge60`: `19`
- `ctx10_6_plt_ge15`: `7`
- `ctx12_8_gdat_ge3`: `10`
- `ctx12_8_got_ge60`: `99`
- `ctx12_8_plt_ge3`: `41`
- `ctx8_4_got_ge60`: `24`
- `ctx8_4_plt_ge40`: `17`
- `elf_plt`: `3`
- `fam_got_ge5`: `50`
- `non_s7_sym_got_ge3`: `413`
- `non_s7_sym_plt_ge2`: `31`
- `tail12_got_ge15`: `16`
- `tail12_plt_ge10`: `16`
- `tail16_got_ge3`: `112`
- `tail16_plt_ge3`: `75`
- `tmpl_got_ge1`: `3`

## Negative Controls

All 5 automated negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`) passed inside `rebuild.py`.

## Reproduction

```bash
python3 -B research/work-items/RE-011-i3918-evm-relocations-wave3/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_evm_i3918_relocations_wave3_115.py
```
