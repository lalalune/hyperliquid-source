# RE-011-i3922-evm-rpc-relocations-wave4

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `evm-rpc` (#3922)
- **Zero-Peeking Proof:** `target_text_reads_during_prediction = 0`, `witness_target_overlap = 0`, `distinct_witness_windows = 1946` (strictly disjoint non-S7 witnesses, `component not in {"evm", "info-api", "evm-rpc"}`), `distinct_rules = 147`.

## Summary

- **Upgraded windows:** `260` (`272,940` B total span)
- **Placed relocations:** `1,000` (`0` mismatches, `0` non-relocation diffs)
- **Surviving relocations:** `4,614`
- **Net-new raw-equal gain:** `+3,988` B (`251,495` -> `255,483` / `272,940` B = `93.6%`)
- **Newly 100.00% raw-equal windows:** `4`
- **`placed.bin` SHA-256:** `31ad670e69c15b3db2918fc4e6d940fdc99cf9938444f7c2a11b5aedbc44edb0`

## Rule Breakdown

- `ctx10_6_got_ge60`: `20`
- `ctx10_6_plt_ge15`: `17`
- `ctx12_8_gdat_ge3`: `1`
- `ctx12_8_got_ge60`: `40`
- `ctx12_8_plt_ge3`: `13`
- `ctx8_4_got_ge60`: `27`
- `ctx8_4_plt_ge40`: `1`
- `elf_got_dyn`: `5`
- `elf_plt`: `7`
- `fam_got_ge5`: `18`
- `non_s7_sym_data_ge12`: `5`
- `non_s7_sym_got_ge3`: `660`
- `non_s7_sym_text_ge12`: `1`
- `tail12_got_ge15`: `8`
- `tail12_plt_ge10`: `5`
- `tail16_got_ge3`: `108`
- `tail16_plt_ge3`: `64`

## Negative Controls

All 5 automated negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`) passed inside `rebuild.py`.

## Reproduction

```bash
python3 -B research/work-items/RE-011-i3922-evm-rpc-relocations-wave4/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_evm_rpc_i3922_relocations_wave4_115.py
```
