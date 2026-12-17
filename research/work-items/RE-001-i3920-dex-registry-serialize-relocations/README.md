# RE-001 (#3920): Node #115 `dex-registry` Serialize Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `dex-registry` (`l1/src/dex_registry/*`, issue `#3920`)
- Gates: `mapped=true`, `built=true`, `behavior=true`, `identity=false` (unchanged; zero new coverage extent)

## Scope

Strictly disjoint from Batch 1 (`RE-001-i3920-hip3-check-and-subdeployers`, 5 new FDEs) and Batch 2 (`RE-001-i3920-dex-registry-relocations`, 197 non-serialize windows). Covers all **80** existing first-party `dex-registry` `Serialize::serialize` windows (`40,721 B`, `1,127` open relocations) across the four pinned serialize censuses:

1. `RE-001-node115-first-party-serialize-census` (`32` enum windows)
2. `RE-001-node115-first-party-serialize-wave2-census` (`17` struct windows)
3. `RE-001-node115-first-party-serialize-wave3-census` (`22` struct windows)
4. `RE-001-node115-first-party-serialize-wave4-census` (`9` struct windows)

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 **before reading any target `dex-registry` `.text` displacement bytes**:

1. **Pure ELF `.dynsym` & `.rela.dyn` `.got` inversions (`elf_glob_dat_memcpy`, `elf_got_*`)**: Resolves all `116 / 116` GOT slots across the 80 windows directly from `.dynsym` `GLOB_DAT` (`memcpy`) and `.got` `R_X86_64_RELATIVE` inversions for matched non-first-party windows (`serde_json::error::Error::syntax`, `core::panicking::panic`, `core::num::overflow_panic::add`, `core::panicking::panic_const_sub_overflow`).
2. **Blind `.rodata` PC-relative jump-table scanning (`rodata_jtable`)**: Scans 4-byte-aligned `.rodata` tables whose `expected_count` cells all land on valid unlinked Capstone instruction boundaries (`31` jump tables).
3. **Held-out non-`dex-registry` crate-banded witnesses (`nv_do_reserve_and_handle`, `nv_format_escaped_str`, `nv_rmp_write_str`)**: Collects strictly held-out (`component != "dex-registry"`) serialize witnesses for `alloc::raw_vec::RawVecInner::do_reserve_and_handle` (`307` calls across the 4 disjoint crate address bands `[0x2300000, 0x2ec0000)`, `[0x2ec0000, 0x3500000)`, `[0x3500000, 0x4700000)`, `[0x4b00000, 0x6400000)`), `serde_json::ser::format_escaped_str_contents` (`13` calls), and `rmp::encode::str::write_str` (`21` calls).
4. **Unique `.rodata` string matching (`rodata_auth_str_uniq`)**: Matches singleton `.rodata` literals from each record's `authenticated_strings` whose byte length matches the unlinked `mov edx, len` immediate (`26` slots).

All multi-copy `.rodata` literals, CGU-specific `serde_json/src/ser.rs` `Location` structs, and per-type field serializer calls (`613` slots) are honestly retained open.

## Measured Results

- **Upgraded windows**: `80 / 80` (`40,721 B`, `0` new coverage extent, `0` dependency drift)
- **Newly 100% raw-equal first-party `dex-registry` FDEs**: **`3`** (`3,522 B`, `relocations: null`)
- **Placed relocations**: **`514 / 514`** proposed (`0` mismatches), **`+1,908` raw-equal bytes** (`36,448 -> 38,356 / 40,721 B`, `94.19%` raw-equal)

## Negative Controls & Verification

- **+8-byte shift controls**: `514 / 514` rejected
- **+4-byte jump-table shift controls**: `31 / 31` rejected
- **1-bit non-relocation flip controls**: `80 / 80` rejected (captured in `rejected.bin`)
- **Zeroing reversibility**: `80 / 80` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction**:
  - `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3920-dex-registry-serialize-relocations/rebuild.py --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_dex_registry_i3920_serialize_relocations_115.py`
  - `(cd research/work-items/RE-001-i3920-dex-registry-serialize-relocations && sha256sum -c MANIFEST.sha256)`
