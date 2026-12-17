# RE-008 (#3926): Node #115 `consensus` Serialize Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `consensus` (`node/consensus/*`, issue `#3926`)
- Gates: `identity=false` (unchanged; zero new coverage extent)

## Scope

Strictly disjoint from `RE-008-i3926-consensus-peer-relocations` (excludes all `116` peer-relocated window IDs) and from `RE-008-i3926-consensus-relocations-wave2` (`30` non-serialize windows). Covers all **29** remaining untouched first-party `consensus` `Serialize::serialize` windows (`15,818 B`) across the four pinned serialize censuses (`serialize-census`, `serialize-wave2`, `serialize-wave3`, `serialize-wave4`). No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `consensus` `.text` displacement bytes:

1. **Pure ELF `.dynsym` & `.rela.dyn` `.got` inversions:** Resolves `91` GOT slots directly (`elf_got_json_syntax`: `21`, `elf_glob_dat_memcpy`: `20`, `elf_got_add_overflow`: `20`, `elf_got_sub_overflow`: `20`, `elf_got_panic`: `10`).
2. **Held-out non-`consensus` crate-banded witnesses:** Collects strictly held-out (`component != "consensus"`) serialize witnesses for `alloc::raw_vec::RawVecInner::do_reserve_and_handle` (`104` calls) and `serde_json::ser::format_escaped_str_contents` (`1` call).
3. **Unique `.rodata` string & blind jump-table matching:** Matches `9` singleton `.rodata` literals (`rodata_auth_str_uniq`) and `1` 4-byte-aligned `.rodata` jump table (`rodata_jtable`).

All multi-copy `.rodata` literals, CGU-specific `Location` structs, and per-type field serializer calls are honestly retained open.

## Measured Results

- **Upgraded windows:** **`29 / 29`** (`15,818 B`, `0` new coverage extent)
- **Placed relocations:** **`206 / 206`** proposed (**`0` mismatches**), **`+773` raw-equal bytes** (`14,139 -> 14,912 / 15,818 B`, `94.27%` raw-equal)

## Negative Controls & Verification

- **+8-byte shift controls:** `206 / 206` rejected
- **+4-byte jump-table shift controls:** `1 / 1` rejected
- **1-bit non-relocation flip controls:** `29 / 29` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `29 / 29` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-008-i3926-consensus-serialize-relocations/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_consensus_i3926_serialize_relocations_115.py
  (cd research/work-items/RE-008-i3926-consensus-serialize-relocations && sha256sum -c MANIFEST.sha256)
  ```
