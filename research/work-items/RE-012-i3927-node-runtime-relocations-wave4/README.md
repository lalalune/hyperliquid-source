# RE-012-i3927-node-runtime-relocations-wave4 (Issue #3927)

- **Component:** `node-runtime` (`#3927`)
- **Target:** Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:** Deterministic, strictly zero-peeking relocation placement (`target_text_reads_during_prediction = 0`, `witness_target_overlap = 0`). No gate changes; no captured execution.

## Summary

- **Upgraded `node-runtime` windows:** `397` (`472,731 B` total span)
- **Relocations placed:** `1655 / 1655` (`0` mismatches = `100.00%` precision; `9238` honestly surviving relocations)
- **Raw-equal bytes:** `432,893` -> `438,827 / 472,731 B` (`91.57%` -> `92.83%`, **`+5,934 B` net-new raw-equal**)
- **Newly 100.00% raw-equal windows:** `9`
- **Distinct non-`node-runtime` witness windows:** `480` across `132` unanimous rules
- **`placed.bin` SHA-256:** `9f3c2f2b183636bfd9e5d9817bd291d9e2475643a45d76ca519b168eb38ba500`

## Zero-Peeking Rule Breakdown (All `0` Mismatches)

| Rule Family | Placed Relocations |
|---|---:|
| `ctx10_6_plt_ge15` | 14 |
| `ctx12_8_glob_dat_ge5` | 13 |
| `ctx12_8_plt_ge5` | 22 |
| `elf_got_dyn` | 82 |
| `elf_plt` | 110 |
| `non_nr_sym_data_ge2` | 9 |
| `non_nr_sym_got_ge2` | 705 |
| `non_nr_sym_text_ge2` | 237 |
| `tail16_got_ge5` | 241 |
| `tail16_plt_ge5` | 215 |
| `tmpl_glob_dat_ge1` | 2 |
| `tmpl_plt_ge1` | 5 |

## Newly 100.00% Raw-Equal Windows

| Window ID | Range | Size | Placed Relocs |
|---|---|---:|---:|
| `node115-poller-handles-2a98680` | `0x2a98680..0x2a986c2` | 66 B | 2 |
| `node115-poller-handles-2c86b80` | `0x2c86b80..0x2c86bc2` | 66 B | 2 |
| `node115-small-body-421a740` | `0x421a740..0x421a8aa` | 362 B | 6 |
| `node115-optional-record-4783720` | `0x4783720..0x4783754` | 52 B | 1 |
| `node115-i3927-quorum-jobs-4f2ea60` | `0x4f2ea60..0x4f2eb40` | 224 B | 5 |
| `node115-fp-i3927-hl-node-validator-string-564e0f0` | `0x564e0f0..0x564e19b` | 171 B | 7 |
| `node115-fp-i3927-hl-node-str-to-owned-5655d60` | `0x5655d60..0x5655dd3` | 115 B | 4 |
| `node115-i3927-quorum-jobs-5a40a00` | `0x5a40a00..0x5a40ae0` | 224 B | 5 |
| `node115-runtime-high-snapshot-job-5a549a0` | `0x5a549a0..0x5a54a3b` | 155 B | 3 |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3927-node-runtime-relocations-wave4/rebuild.py --check --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_node_runtime_i3927_relocations_wave4_115.py
(cd research/work-items/RE-012-i3927-node-runtime-relocations-wave4 && sha256sum -c MANIFEST.sha256)
```

Pre- and post-promotion idempotence is guaranteed via `ReplacedRows` with the `#501` self-evidence skip guard.
All five negative controls (`truncation`, `va_plus_1_shift`, `tva_plus_4_perturb`, `non_reloc_bitflip`, `reversibility`) are enforced on every run.
