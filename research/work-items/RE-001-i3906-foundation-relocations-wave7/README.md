# RE-001-i3906-foundation-relocations-wave7

Strictly zero-peeking relocation placement upgrade for `5,000` high-gain-density registered Node `#115` `foundation` (`#3906`) `.text` windows (`+26,391 B` net-new raw-equal bytes, `6,707 / 6,707` relocations placed, `0` mismatches).

## Target binding

- **Artifact:** Linux x86-64 `hl-node` release `#115`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`#3906`)
- **`placed.bin` SHA-256:** `6144ecaf5e410252ab24edddbcd4a15c46dc048205ee6bd208a3e7cc70fefa51` (`2,658,582 B`)

## Summary

| Metric | Value |
| --- | ---: |
| Upgraded `foundation` windows | `5,000` |
| Total window bytes | `2,658,582 B` |
| Raw-equal bytes (before -> after) | `2,407,599 -> 2,433,990 B` |
| Net-new raw-equal gain | `+26,391 B` |
| Relocations placed / mismatches | `6,707 / 0` (`100.00%`) |
| Surviving relocations | `60,203` |
| Disjoint non-`foundation` witnesses | `4,626` (`target_text_reads_during_prediction = 0`) |

## Zero-peeking rules & tiers

All predictions are learned strictly from `component != "foundation"` witness windows (`witness_vas ∩ target_vas == ∅`, enforced at runtime by `AuditedTextReader` with `0` target `.text` reads during prediction) and ELF `.plt` / `.rela.dyn` (`R_X86_64_GLOB_DAT`) metadata:

- `ctx12_8_ext` (`>= 3` unanimous non-`foundation` witnesses, `.plt`/`.rela.dyn` `GLOB_DAT`): `4,298` placements
- `tail16_ext` (`>= 5` unanimous non-`foundation` witnesses at end-of-window, `.plt`/`.rela.dyn` `GLOB_DAT`): `1,653` placements
- `ctx16_12_int` (`>= 80` unanimous non-`foundation` witnesses, universal internal `.text` runtime helper): `756` placements

## Pre- & post-promotion idempotence and reproduction

`rebuild.py` uses `ReplacedRows` for both targets (with self-evidence skip guard for `research/work-items/RE-001-i3906-foundation-relocations-wave7/comparison.json`) and witnesses, and enforces `5/5` negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`).

```bash
python3 -O -B research/work-items/RE-001-i3906-foundation-relocations-wave7/rebuild.py --check --double-build --controls
python3 -O -B -m unittest tests/test_foundation_i3906_relocations_wave7_115.py
```
