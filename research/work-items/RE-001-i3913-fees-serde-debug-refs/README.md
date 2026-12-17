# RE-001-i3913-fees-serde-debug-refs

Independent zero-peeking relocation placements across all **73** remaining
non-expecting first-party `fees` windows in Linux x86-64 `hl-node` #115
(`33,012 B`, strictly disjoint from Batch 1 `RE-001-i3913-fees-expecting-and-business-refs`).

## Target

- Binary: `artifacts/node/115/hl-node`
- Size: `105,896,032` bytes
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `fees` (GitHub issue #3913)

## Method (Zero Circularity / Zero Byte Transplantation)

Every placement starts strictly from the archived `rustc +1.95.0` compiled object
bytes (`prior_candidate`), resolves each target VA without inspecting any caller's
displacement in `hl-node`, writes only the 4-byte PC-relative relocation slot,
and verifies exact reversibility back to `prior_body_sha256`:

1. **Runtime GOT & PLT bindings (176/176 = 100% placed: 155 GOT + 21 PLT)**:
   - Derived from ELF `.rela.dyn` (`R_X86_64_RELATIVE`, `R_X86_64_GLOB_DAT`),
     `.rela.plt` (`R_X86_64_JUMP_SLOT`), `.got`, `.plt`, and already-matched
     windows in `research/byte-windows.json`:
     `_Unwind_Resume@plt` (`0x63f0a50`), `memcpy` (`0x64df508`),
     `_rjem_sdallocx` (`0x64df4a0`), `overflow_panic::add` (`0x64df520`),
     `panic_const_sub_overflow` (`0x64df848`), `String::from_utf8_lossy` (`0x64df640`),
     `core::panicking::panic` (`0x64df730`), `DebugStruct::field` (`0x64dfad0`),
     and `serde_json::error::Error::syntax` (`0x64e0b08`).
   - Classified strictly from compiled-body instruction signatures (including
     branch-predicate separation of `overflow_panic::add` [`cmp ..., -1/-2; je`]
     vs `panic_const_sub_overflow` [`test r13, r13; je`]).
2. **`.rodata` PC-relative jump tables (12/12 = 100% placed)**:
   - Blind 4-byte-aligned `.rodata` scan verifying every switch arm lands on a
     valid compiled instruction boundary inside `[start, end)` with `ncells`
     extracted from the compiled bounds check (`cmp ..., imm`).
3. **`.rodata.cst16` 16-byte SIMD field-name constants (44/44 = 100% placed)**:
   - Derived directly from the Rust serde field schemas (`BaseFeeRates`,
     `ApproveBuilderFeeAction`, `FeeSchedule`) and uniquely matched in the
     16-byte-aligned `.rodata.cst16` pool (`0x44f000..0x458000`).
4. **Unique `.rodata` string literals (30 placed)**:
   - Rust 1.95 `core::fmt::builders` static delimiter anchors (`0x46e92e`,
     `0x46e84c`, `0x46e84d`, `0x46e7c2`, `0x46e7c4`, `0x46e7c5`) plus unique
     `fees` struct/field names verified against compiled length immediates.
5. **Unique `.data.rel.ro` vtables & `FIELDS` tables (7 placed)**:
   - `PadAdapter::write_str` (`0x64078f8`), `<&dyn Debug as Debug>::fmt` (`0x6407988`),
     `decibps_fmt` (`0x6452ba8`), `decibps_ref_fmt` (`0x64526c0`),
     `Discount::fmt` (`0x646a1e0`), `<&T as Debug>::fmt` `0x3d81880` (`0x64690b0`),
     and the unique `[referrerStates, l4Snapshots]` `FIELDS` table (`0x643ad50`).

Ambiguous multi-CGU sites (`534 / 803` relocations: per-CGU `FIELDS` tables,
per-CGU `serde_json` `Location` structs, per-CGU `do_reserve_and_handle` /
`serialize_entry` / `unknown_variant` copies, multi-hit short strings/vtables)
remain honestly unplaced with their original relocation masks intact.

## Measured Results

- Candidate windows upgraded: **73 / 73** (`33,012 B`)
- Relocations placed: **269 / 803** (`155` GOT, `21` PLT, `44` `.rodata.cst16`, `42` `.rodata`, `7` `.data.rel.ro`)
- Relocations remaining masked: **534** (0 non-relocation diffs)
- Raw-equal bytes on upgraded windows: `29,955 -> 31,019 / 33,012 B` (**+1,064 raw-equal bytes**, `93.96%` raw-equal)
- `placed.bin` SHA-256: `a6b8b56dfe3ffabfb5f0b068f87cca417166c683922ee464c0d2b249991a06f0`
- Negative controls rejected: **342 / 342** (`73` 1-bit flips + `269` `+8`-byte shifts)
- Gate status: `fees` `identity` remains `false` (unmatched core `fees` business-logic FDEs still open).

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3913-fees-serde-debug-refs && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3913-fees-serde-debug-refs/rebuild.py --verify --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_fees_i3913_serde_debug_refs_115.py
```
