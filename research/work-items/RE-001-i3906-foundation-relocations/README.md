# RE-001 (#3906): Node #115 `foundation` Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `foundation` (`base/src/*`, issue `#3906`)
- Gates: `identity=false` (unchanged; this packet resolves relocations on existing matched windows and does not flip any acceptance gate)

## Scope

Covers all `52` first-party `foundation` byte-windows already registered in `research/byte-windows.json` across seven multi-component censuses (`RE-001-node115-first-party-wave4-consolidation`, `RE-001-node115-first-party-wave5-consolidation`, `RE-001-node115-first-party-debug-wave1-census`, `RE-001-node115-first-party-serialize-wave2-census`, `RE-001-node115-first-party-serialize-wave3-census`, `RE-001-node115-first-party-serialize-wave4-census`, and `RE-012-node115-wave20-fp-base-node-forks-census`). Strictly disjoint from `RE-012-node115-listen-bind` and all individually placed `foundation` packets. No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `foundation` `.text` displacement bytes:

1. **`nv_debug_fmt_shared` (`80` slots):** Strictly held-out `component != "foundation"` witnesses from `wave4-consolidation` and `debug-wave1-census` for `DebugStruct::field` GOT (`0x64dfad0`), `DebugStruct::finish` `" }"` (`0x46e92e`) and `"}"` (`0x46e84c`), `DebugTuple` `"(("`/`"("`/`",\n"`/`")]"` literals (`0x46e7c4`/`0x46e7c5`/`0x46e7c2`/`0x46e84d`), and `NaiveDateTime` Debug vtable (`0x64078f8`).
2. **`rodata_unique_str` (`52` slots):** Unique `.rodata` string literals and contiguous field-name blocks (`count == 1` across all of `.rodata`), gated by exact unlinked length immediates or `cmovne` literal pairs (`PhraseCheckError`, `ZipInnerArgs`, `LogSettings`, `base::Time::fmt`, `TimeNDelta`, `LatencySummaryStats`, `LatencyStats`, `EmaTrackerPretty`, `EmaTrackerCompact`). Ambiguous multi-copy literals (e.g. `throttle`, `bucket_n`) are honestly skipped.
3. **`nv_serialize_got` (`42` slots):** Strictly held-out `component != "foundation"` witnesses from `serialize-wave2/3/4-census` for `serde_json` finish/write (`0x64e0b08`), `memcpy` (`0x64df508`), `panic` (`0x64df730`), `panic_const_add_overflow` (`0x64df520`), and `panic_const_sub_overflow` (`0x64df848`), gated by exact unlinked instruction context.
4. **`thinlto_ext_panic_got` (`17` slots) & `thinlto_ext_unwind_plt` (`1` slot):** Independently published `RE-002-node115-thinlto-external-slots-link/bindings.json` bindings (`panic_bounds_check`, `panic_const_mul_overflow`, `expect_failed`, `panic_in_cleanup`, `_Unwind_Resume@PLT`), gated by exact unlinked instruction shapes.
5. **`rodata_crate_tables` (`2` slots):** Pure `.rodata` exact lookup for `Crate::Debug` (13 workspace crates from `src/node115-base/src/log_settings.rs`): unique 13-entry `u64` length table (`0x466b90`) and unique 4-byte-aligned relative string offset table (`0x466bf8`).
6. **`elf_short_string_self_got` (`1` slot) & `elf_short_string_panic_loc` (`2` slots):** Pure `.rela.dyn` `R_X86_64_RELATIVE` inversion for `short_string_pack_rec` self-recursion GOT slot (`0x64e0fe0`) and unique `.data.rel.ro` `core::panic::Location` records for `base/src/short_string.rs:52` (col 9 at `0x63fdc68`, col 28 at `0x63fdc80`).

## Measured Results

- **Eligible / Upgraded / Skipped windows:** `52` eligible, **`52 / 52` upgraded (`17,773 B`)**, `0` skipped
- **Newly 100% raw-equal `foundation` windows:** **`3`** (`187 B`, `relocations: null`):
  - `node115-fp-w4-1534270` (`<&Crate as Debug>::fmt`, `47 B`, 2/2 relocs)
  - `node115-fp-w4-1544470` (`<&PhraseCheckError as Debug>::fmt`, `51 B`, 2/2 relocs)
  - `node115-fp-w4-15472b0` (`base/src/short_string.rs:52 short_string_pack_rec`, `89 B`, 5/5 relocs)
- **Partial windows (honestly left open):** `49` (`375` surviving open relocations)
- **Placed relocations:** **`197 / 197`** proposed (**`0` mismatches**), **`+779` raw-equal bytes** (`15,617 -> 16,396 / 17,773 B`, `92.25%` raw-equal across all 52 upgraded windows)

## Negative Controls & Verification

- **+8-byte shift controls:** `197 / 197` rejected
- **1-bit non-relocation flip controls:** `52 / 52` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `52 / 52` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-001-i3906-foundation-relocations/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_foundation_i3906_relocations_115.py
  (cd research/work-items/RE-001-i3906-foundation-relocations && sha256sum -c MANIFEST.sha256)
  ```
