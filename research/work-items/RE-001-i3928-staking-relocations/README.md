# RE-001 (#3928): Node #115 `staking` Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `staking` (`l1/staking.rs`, `l1/c_staking/*`, issue `#3928`)
- Gates: `identity=false` (unchanged; this packet resolves relocations on existing matched windows and does not flip any acceptance gate)

## Scope

Covers `377` eligible first-party `staking` byte-windows already registered in `research/byte-windows.json` across eight pinned censuses (`RE-001-node115-first-party-wave4-consolidation`, `RE-001-node115-first-party-byte-census`, `RE-008-node115-staking-state-field-visitors`, `RE-001-node115-first-party-serde-{thinlto,wave2,wave3}-census`, `RE-001-node115-first-party-wave6-consolidation`, and `RE-001-node115-first-party-ws-thinlto-wave1-census`). No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `staking` `.text` displacement bytes:

1. **Whole-description `.rodata` literal matching (`rodata_expecting`, `93` slots):** Unique singleton `.rodata` matches for `Visitor::expecting` diagnostic strings gated by unlinked `mov edx, <len>`; multi-copy strings are honestly skipped.
2. **Blind `.rodata` PC-relative jump-table scanning (`rodata_jtable`, `109` slots):** Scans 4-byte-aligned `.rodata` tables whose targets land exclusively on valid unlinked Capstone instruction boundaries using the switch-bound immediate.
3. **`.data.rel.ro` `&[&str]` slice-table lookup (`dr_slice_table_reg3`, `85` slots):** Resolves variant/field `&[&str]` tables via `.rela.dyn` `R_X86_64_RELATIVE` entries from published string lists.
4. **Pure ELF `.dynsym`/`.rela.dyn` GOT inversion (`elf_glob_dat_bcmp`, `5` slots):** Resolves `bcmp` directly from `.dynsym` + `.rela.dyn` `R_X86_64_GLOB_DAT` (`0x64df9f8`).
5. **Strictly held-out non-`staking` witnesses (`nv_got_sdallocx`: `158`, `nv_serde_err`: `142`, `nv_from_utf8_lossy`: `79`, `nv_plt_unwind_resume`: `79`):** Collects runtime helper witnesses solely from `component != "staking"` windows.
6. **Unlinked Capstone match-arm literal decoding (`rodata_cst16_arm`, `262` slots):** Extracts field/variant index `k` strictly from unlinked return stores and SIMD load shapes (`movdqu`/`movq`/`movd`/`movzx`) to resolve unique 16-byte-aligned `.rodata.cst16` chunks (`0x44f000..0x458000`).

## Measured Results

- **Eligible / Upgraded / Skipped windows:** `377` eligible, **`271` upgraded (`92,558 B`)**, `82` honestly skipped (and `24` already raw-equal with `0` open relocations)
- **Newly 100% raw-equal `staking` windows:** **`209`** (`48,654 B`, `relocations: null`)
- **Partial windows (honestly left open):** `62` (`62` surviving open relocations)
- **Placed relocations:** **`1,012 / 1,012`** proposed (**`0` mismatches**), **`+3,946` raw-equal bytes** (`88,372 -> 92,318 / 92,558 B`, `99.74%` raw-equal across upgraded windows)

## Negative Controls & Verification

- **+8-byte shift controls:** `1,012 / 1,012` rejected
- **+4-byte jump-table shift controls:** `109 / 109` rejected
- **1-bit non-relocation flip controls:** `271 / 271` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `271 / 271` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3928-staking-relocations/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_staking_i3928_relocations_115.py
  (cd research/work-items/RE-001-i3928-staking-relocations && sha256sum -c MANIFEST.sha256)
  ```
