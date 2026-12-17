# RE-001 (#3928): Node #115 `staking` Serialize Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `staking` (`l1/staking.rs`, `l1/c_staking/*`, issue `#3928`)
- Gates: `identity=false` (unchanged; zero new coverage extent)

## Scope

Strictly disjoint from `RE-001-i3928-staking-relocations` (271 non-serialize windows). Covers all **36** existing first-party `staking` `Serialize::serialize` windows (`17,998 B`) across the four pinned serialize censuses (`serialize-census`, `serialize-wave2`, `serialize-wave3`, `serialize-wave4`). No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `staking` `.text` displacement bytes:

1. **Pure ELF `.dynsym` & `.rela.dyn` `.got` inversions:** Resolves `106` GOT slots directly (`elf_got_json_syntax`: `28`, `elf_got_add_overflow`: `26`, `elf_glob_dat_memcpy`: `23`, `elf_got_sub_overflow`: `23`, `elf_got_panic`: `6`).
2. **Held-out non-`staking` crate-banded witnesses:** Collects strictly held-out (`component != "staking"`) serialize witnesses for `alloc::raw_vec::RawVecInner::do_reserve_and_handle` (`125` calls) and `serde_json::ser::format_escaped_str_contents` (`2` calls).
3. **Unique `.rodata` string matching (`rodata_auth_str_uniq`, `4` slots):** Matches singleton `.rodata` literals from each record's `authenticated_strings` matching the unlinked length immediate.

All multi-copy `.rodata` literals, CGU-specific `Location` structs, and per-type field serializer calls are honestly retained open.

## Measured Results

- **Upgraded windows:** **`36 / 36`** (`17,998 B`, `0` new coverage extent)
- **Newly 100% raw-equal `staking` FDEs:** **`3`** (`1,086 B`, `relocations: null`)
- **Placed relocations:** **`237 / 237`** proposed (**`0` mismatches**), **`+862` raw-equal bytes** (`16,251 -> 17,113 / 17,998 B`, `95.08%` raw-equal)

## Negative Controls & Verification

- **+8-byte shift controls:** `237 / 237` rejected
- **1-bit non-relocation flip controls:** `36 / 36` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `36 / 36` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3928-staking-serialize-relocations/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_staking_i3928_serialize_relocations_115.py
  (cd research/work-items/RE-001-i3928-staking-serialize-relocations && sha256sum -c MANIFEST.sha256)
  ```
