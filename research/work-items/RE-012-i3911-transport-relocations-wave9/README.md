# RE-012-i3911-transport-relocations-wave9

Strictly zero-peeking relocation placement wave for registered `transport` (#3911) windows on Linux x86-64 Node `#115` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Target:** Linux x86-64 `hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component:** `transport` (`#3911`)
- **Upgraded windows:** `21` (`5,727` B total span)
- **Relocations placed:** `52 / 52` (`0` mismatches = `100.00%` precision; `102` surviving relocations)
- **Raw-equal bytes:** `5,193` -> `5,378` / `5,727` B (`90.68%` -> `93.91%`, **`+185 B`** net-new raw-equal, **`0`** newly `100.00%` raw-equal windows)
- **Zero-peeking invariants:** `target_text_reads_during_prediction = 0`, `witness_target_overlap = 0` (`126` strictly disjoint non-`transport` witness windows, `27` unanimous rules)
- **Placed blob SHA-256:** `7881af843d1d20d1dffd4816db98a2597b703253869cc4061effe44b0e34d72d`

### Placement breakdown by rule

- `ctx10_6_plt_ge10`: `1`
- `ctx12_8_got_ge3`: `7`
- `ctx12_8_plt_ge3`: `2`
- `elf_got_dyn`: `2`
- `elf_plt`: `3`
- `non_tr_sym_got_ge2`: `19`
- `tail16_glob_dat_ge5`: `1`
- `tail16_got_ge5`: `12`
- `tail16_plt_ge5`: `5`

## Verification & Negative Controls

`rebuild.py` uses `AuditedTextReader` to fail immediately on any target `.text` read during Phase 1 prediction, resolves live spans via `byte_progress.load_registry(REPO_ROOT)` + `ReplacedRows` (with self-evidence skip guard for post-promotion idempotence), enforces deterministic `--double-build`, verifies `byte_progress.compare` (`0` non-relocation diffs) on every record, and enforces all 5 negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`).

```sh
python3 -B -O research/work-items/RE-012-i3911-transport-relocations-wave9/rebuild.py --check --double-build
python3 -B -O -m unittest tests/test_transport_i3911_relocations_wave9_115.py
```
