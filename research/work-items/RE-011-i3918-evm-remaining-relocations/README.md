# RE-011: Node #115 First-Party `evm` Remaining Non-Expecting Relocation Placements (Refs #3918)

## Target and Scope

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64 ELF)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes)
- **Component**: `evm` (first-party windows only; `dependency: null`)
- **Disjointness**: Strictly disjoint from Batch 1 (`RE-011-i3918-precompile-routing`, 4 new FDEs) and Batch 2 (`RE-011-i3918-evm-relocations-raw-equal`, 84 existing `evm` windows).
- **Gate status**: `evm` `identity` gate remains `false` (no gate flip; zero new coverage extent).

## Independent Zero-Peeking Methodology

`rebuild.py` derives and freezes **all** relocation target predictions before reading any `evm` target `.text` bytes:

1. **Held-out non-`evm` witnesses** (`component != "evm"` across 12 pinned historical censuses):
   - Runtime GOT/PLT slots: `_rjem_sdallocx` (`0x64df4a0`), `String::from_utf8_lossy` (`0x64df640`), `_Unwind_Resume@plt` (`0x63f0a50`).
   - Per-region `rmp_serde` / `serde_json` `unknown_field` and `unknown_variant` helpers disambiguated strictly by each callee's own `.rodata` diagnostic literal (`"unknown field"` / `"unknown variant"`).
   - Unique `Serialize` (`48` placements) and `ws-thinlto` `visit_seq` (`4` placements) GOT call contexts.
2. **Blind `.rodata` PIC jump-table scan**: 4-byte-aligned signed-int32 tables whose entries all land on exact Capstone-5.0.7 instruction boundaries of the unlinked compiler bytes (`4` jump tables).
3. **ELF `.data.rel.ro` + `.rela.dyn` (`R_X86_64_RELATIVE`) `&[&str]` slice tables**: matched against each visitor's recorded variant/field string list (unique 1-hit `2`, 3-crate regional 1-per-band `23`).
4. **Honest partial retention**: All `426` remaining unpredicted/ambiguous relocations retain their original four zero bytes and relocation mask entries.

## Verified Results

- **Eligible windows scanned**: `59`
- **Windows upgraded**: `58` (`24,185` B total; each preserves its inline `prior_candidate`)
- **Newly 100% raw-equal `evm` FDEs (`relocations: null`)**: **`25` windows (`6,957` B)**
- **Relocations placed**: **`208 / 634`** (`0` mismatches; `426` honestly retained masked)
- **Raw-equal bytes**: `21,809 -> 22,624 / 24,185` B (**`+815` raw-equal bytes**)
- **Negative & reversibility controls**:
  - `208 / 208` `+8`-byte target shifts rejected
  - `4 / 4` `+4`-byte jump-table shifts rejected
  - `58 / 58` 1-bit unmasked flips rejected
  - `58 / 58` exact reversibility to original unlinked census bytes verified

## Tool Versions & Verification

- Python `3.14` + Capstone `5.0.7` (exact versions recorded in `comparison.json`)
- Reproduce & verify:
  - `(cd research/work-items/RE-011-i3918-evm-remaining-relocations && sha256sum -c MANIFEST.sha256)`
  - `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3918-evm-remaining-relocations/rebuild.py --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_evm_i3918_remaining_relocations_115.py`
