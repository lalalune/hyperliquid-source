# RE-009 #3910: Zero-peeking relocation placement for `storage` windows (Wave 5)

- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 node `#115`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes; parsed statically as data, never executed).
- **Component**: `storage` (Issue `#3910`).
- **Base commit**: `1baf303e683` (`origin/main`).
- **Leaves Dec 16 Wave 4 (`RE-009-i3910-storage-relocations-wave4`) and Wave 3 untouched.**

## Summary

`rebuild.py` upgrades **`50` `storage` windows (`41,196 B` span)** — including newly registered first-party block writer `0x5828a30` (`19/29` relocations placed, `+57 B` raw-equal) — using strictly zero-peeking oracles frozen before reading any byte of target `storage` `.text`:

- **Relocations placed**: **`289 / 289` (`100.00%` precision, `0` rejected, `0` non-relocation diffs)**; surviving relocations reduced `854 -> 565` (every surviving relocation carries `width: 4`).
- **Raw-equal gain**: **`+1,104 B`** (`38,484 -> 39,588 B`), with **`2` newly `100.00%` raw-equal windows** (`0x35bfa90` `389 B`, `0x3d87230` `56 B`).
- **Artifact**: `placed.bin` (`41,196 B`), SHA-256 `37c4931b9d6139264184ff774f59b3cd3194522fd4931edcfb246a68becf7f3e`.

## Strictly zero-peeking oracles

Every destination VA is predicted strictly before reading target `storage` `.text`:

| Oracle | Placed | Basis |
| --- | ---: | --- |
| `non_s_reg_fn_got` | 161 | `24` immutable non-`storage` registered function-symbol witnesses mapped through unique `.rela.dyn` `R_X86_64_RELATIVE` `.got` slots |
| `non_s_sym` | 42 | `12` immutable non-`storage` unanimous concrete relocation symbol witnesses (`.got` strictly within `[got_lo, got_hi)` + bidirectional `R_X86_64_RELATIVE`) |
| `elf_plt` | 36 | Pure `#115` ELF `.plt` / `.rela.plt` entries |
| `elf_got_dyn` | 36 | Pure `#115` ELF `.rela.dyn` `R_X86_64_GLOB_DAT` entries |
| `rodata_jtable` | 8 | Blind unique 4-byte-aligned `.rodata` PC-relative jump-table scan validated against unlinked Capstone instruction boundaries and straight-line `cmp` + `ja`/`jae`/`jb`/`jbe` guards |
| `non_s_tmpl` | 6 | `2` immutable non-`storage` unanimous masked-body template witnesses (`nwit >= 2` or destination in `.plt`/`.got`) |
| **Total** | **289** | **0 rejected (`100.00%` precision)** |

Generic/closure/`drop_in_place` symbols, multi-slot GOT symbols, relaxed relocations, multi-copy `.rodata` literals, and unresolved symbols are left untouched in `surviving_relocations`.

## Controls and post-promotion safety

- **Reversibility**: restoring the `289` placed 4-byte fields reproduces `prior_source_body_sha256` on `50/50` windows.
- **`+8`-byte shift rejection**: shifting each predicted displacement by `+8` bytes is rejected on `289/289` sites.
- **`1`-bit flip rejection**: flipping 1 bit in a placed relocation fails `byte_progress.compare` on `50/50` windows.
- **Disjointness**: every `sym`, `reg_fn`, and `tmpl` witness anchor is verified to belong to `component != "storage"` and not overlap any upgraded `storage` VA range.
- **Post-promotion-safe**: `check_committed` re-derives every placement from pure ELF tables and the pinned immutable witness anchors + `prior_source` slices, independent of future registry promotions.

## Reproduce

```sh
p=research/work-items/RE-009-i3910-storage-relocations-wave5
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --check --stage-check
python3 -B -O -m unittest tests/test_storage_i3910_relocations_wave5_115.py
```

No component gate (`research/components.json` / `docs/PROGRESS.md`) is edited here. Ready for sharded registry promotion (`placed.bin` + `comparison.json` `records[i].surviving_relocations`).
