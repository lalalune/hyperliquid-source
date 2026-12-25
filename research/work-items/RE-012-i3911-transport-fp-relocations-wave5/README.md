# RE-012-i3911-transport-fp-relocations-wave5

Zero-peeking relocation placement for Linux x86-64 **hl-node #115** first-party
`transport` byte windows (Wave 5, Refs `#3911`).

## Target Authority

- **Artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Summary

| Metric | Value |
| --- | --- |
| Upgraded first-party `transport` windows | `52` (`47,112 B` total span, incl. `0x5a35480`) |
| Proposed / placed relocations | **`479 / 479`** (`100.00%` precision, `0` rejected) |
| Surviving relocations | `1,264 -> 785` (`-479` relocations eliminated) |
| Raw-equal bytes (upgraded slice) | `42,575 -> 44,238` (**`+1,663 B` net-new raw-equal**) |
| `placed.bin` SHA-256 | `67ca909b14c8618373f5d52903ddca36d78cbd4a0a8e38b03f0e416199149ad4` |
| Reversibility / `+8` shift / `1`-bit flip controls | `52/52` / `479/479` / `52/52` |

### Zero-Peeking Oracle Breakdown

Every destination VA is frozen in Phase 1 / Phase 2 **strictly before reading a
single byte of target `transport` `.text`**:

| Oracle | Placed | Source (strictly zero-peeking on `transport`) |
| --- | ---: | --- |
| `elf_plt` | `51` | Pure ELF `.plt` / `.rela.plt` (`_Unwind_Resume`, `memcpy`, etc.) |
| `elf_got_dyn` | `37` | Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` (`_rjem_mallocx`, etc.) |
| `non_t_sym` | `324` | Strictly non-`transport` (`component != "transport"`, `29` immutable anchors from `62,012` held-out windows) unanimous concrete symbols, with `GOT` slots strictly filtered to unrelaxed `.got` `[got_lo, got_hi)` + `.rela.dyn` `R_X86_64_RELATIVE` GOT -> `.text` derivation (resolving `panic_in_cleanup`, `_rjem_sdallocx`, etc.) |
| `non_t_tmpl` | `37` | Strictly non-`transport` (`21` immutable anchors) unanimous masked-body templates (`nwit >= 2` or pure ELF `.plt`/`.got` `GLOB_DAT` targets) |
| `rodata_const` | `22` | Unique `.rodata` scan (`count == 1`, `len >= 4`) of clean-room compiled constants |
| `rodata_jtable` | `8` | Unique 4-byte-aligned `.rodata` PC-relative jump-table scan validated strictly against unlinked Capstone instruction boundaries inside `[start, end)` |
| **Total** | **`479`** | **`0` rejected (`100.00%` precision)** |

Multi-slot GOT symbols, multi-copy `.rodata` strings, CGU-local vtables/locations,
relaxed psABI GOT/TLS sites, and generic/closure callees are honestly left unplaced
in `surviving_relocations`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-transport-fp-relocations-wave5/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_transport_i3911_fp_relocations_wave5_115.py
```

`rebuild.py --check` is self-contained and post-promotion-safe: it re-verifies
all `29` symbol and `21` template non-`transport` witness anchors directly from
their immutable `research/work-items/*` source files (enforcing `component != "transport"`
and zero VA overlap with every upgraded `transport` window), re-runs blind Phase-2
placement from each window's immutable `prior_source`, verifies byte-for-byte
equality with `placed.bin`, and validates `byte_progress.compare(placed, target, surviving)`
plus all reversibility, `+8`-byte shift, and `1`-bit flip controls.
