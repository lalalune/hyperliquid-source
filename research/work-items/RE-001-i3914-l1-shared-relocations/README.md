# RE-001-i3914-l1-shared-relocations — Node #115 `l1-shared` Zero-Peeking Relocation Placements

- **Issue**: #3914 (`Node #115 acceptance: Remaining L1 state helpers (l1-shared)`)
- **Component**: `l1-shared`
- **Target artifact**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Gate status**: `identity` remains `false` (this batch resolves independently derivable relocations across the 77 pre-existing relocation-only `l1-shared` windows; unmatched `l1-shared` FDEs and residual relocation closure remain open).

## Scope & Zero-Peeking Discipline

This packet upgrades all **77 / 77** pre-existing relocation-only `l1-shared` baseline windows (`11,970` bytes total, `384` total relocations across 11 baseline census packets, strictly disjoint from newer `RE-001-i3914-*` packets) using strictly independent, non-circular prediction rules. No target `.text` byte inside any `l1-shared` window is read until after every predicted destination vector is frozen in Phase 2 of `rebuild.py`.

### Independent Placement Rules

1. **`rodata_expecting` (40 slots -> 40 newly 100% raw-equal FDEs)**: Two-tier exact `.rodata` match for all 40 `Visitor::expecting` whole-description strings (excluding `tuple ` prefix for `struct ` and ` with `/`::` suffixes; disambiguating CamelCase continuations only when tier-1 has >1 match).
2. **`rodata_cst16_expanded_addr` (32 slots -> 2 newly 100% raw-equal FDEs)**: 16-byte-aligned `.rodata.cst16` SIMD constant placement for `nonce_set::is_expanded_set_a` (`0x421a520..0x421a67b`) and `nonce_set::is_expanded_set_b` (`0x421a3c0..0x421a51b`), driven strictly by the 16 20-byte addresses in pinned unlinked `RE-010-node115-action-logic-byte-matches/std_logic/main.rs`.
3. **`rodata_jtable` (4 slots)**: Capstone-verified 4-byte-aligned `.rodata` PIC jump-table scanning using only unlinked instruction boundaries (`NodeRole::fmt` `0x1553730` -> `0x466d40`, `NodeRole` JSON `visit_str` `0x1543ce0` -> `0x466ca8` & `0x57c3c90` -> `0x935158`, `ChainExt::chain_config` `0x46f3fc0` -> `0x7d92d4`).
4. **`rodata_noderole_block` (4 slots) + `nv_w4_display_pad_got` (4 slots) -> `NodeRole::fmt` (`0x1553730`) newly 100% raw-equal**: Contiguous 4-variant `.rodata` literal block (`bridge-voterreference-oracle-publisheroutcome-votervisor`, 2 copies in `.rodata`) + held-out wave-4 `Display::fmt` `ff 25` tail-call `.got` witness (`0x64df720`).
5. **`rodata_cst16_noderole` (4 slots) + `dr_slice_table_noderole` (2 slots) + `nv_serde_err_band4` (9 slots) -> `NodeRole` JSON `visit_str` (`0x57c3c90`) newly 100% raw-equal**: Standalone 16B-aligned `.rodata.cst16` (`oracle-publisher`, `reference-oracle`), `.data.rel.ro` 4-variant `&[&str]` slice tables (`0x63fda68`, `0x64b09b8` via `.rela.dyn` `R_X86_64_RELATIVE`), and held-out non-`l1-shared` serde error helpers per 4-band codegen region (`<0x2000000`, `0x2000000..0x3500000`, `0x3500000..0x4b00000`, `>=0x4b00000`), disambiguated via each helper FDE's own `.rodata` `"unknown field"` / `"unknown variant"` diagnostic.
6. **`nv_from_utf8_lossy` (5) + `nv_got_sdallocx` (11) + `nv_plt_unwind_resume` (8)**: Held-out non-`l1-shared` serde visitor runtime `.got`/`.plt` witnesses across `ActionNonceField` (8 windows) and `NonceSet::deserialize` (3 windows).
7. **`nv_debug_tuple_shared` (55) + `rodata_unique_type` (1) + `nv_debug_struct_shared` (6)**: Held-out tuple-struct `Debug::fmt` unanimous slots (`(`, `(`, `PadAdapter` vtable `0x64078f8`, `,\n`, `)`), unique `.rodata` `"PriorityRateLimit"` (`0x91fda9`), and held-out `DebugStruct` unanimous `(DebugStruct::field .got 0x64dfad0, " }", "}")`.
8. **`rodata_unique_str` (3) + `dr_unique_location` (4) + `nv_std_panic_got` (4) + `nv_std_once_got` (1)**: Unique `.rodata` `"nonce invariant"` (`0x7c958c`), unique `.data.rel.ro` `core::panic::Location` records (`l1/src/nonce_set.rs` `0x6483ff8`, `l1/src/chain_ext.rs` `0x6493830`), and held-out `RE-002-node115-std-census` `core::panicking::panic` (`0x64df6b8`) & `Once::call` (`0x64df9f0`) `.got` witnesses.
9. **`nv_serialize_*` (39 slots)**: Held-out `serialize-wave3`/`wave4` witnesses for `HyperliquidityState` (×3) and `SpotHyperliquidityRange` (×2): per-band `"internal error: entered unreachable code"` (5), per-band `Location` (5), per-band post-unreachable drop helper (11), context-unique `.got` slots (16), and single-trailing-GOT panic call (2).
10. **`nv_peer_tmpl_global` (2) + `nv_peer_tmpl_band4` (10)**: Held-out exact template peers (`9` non-`l1-shared` peers, 3 per band) for `UserAndNonce::visit_seq` (`0x18037c0`, `0x2f87c90`).

## Measured Results

- **Upgraded baseline `l1-shared` windows**: `77 / 77` (`11,970` bytes; `0` new coverage extent, `0` overlaps)
- **Newly 100% raw-equal `l1-shared` FDEs (`relocations: null`)**: **`44`** (`2,034` bytes, raising `l1-shared` `raw_equal_windows` from `2 -> 46`)
  - `40` `Visitor::expecting` FDEs (`1,000` B)
  - `2` `nonce_set::is_expanded_set_{a,b}` FDEs (`694` B: `0x421a3c0`, `0x421a520`)
  - `1` `NodeRole::fmt Display` FDE (`106` B: `0x1553730`)
  - `1` `NodeRole` 4-variant JSON `visit_str` FDE (`234` B: `0x57c3c90`)
- **Placed relocations**: **`248 / 248`** proposed slots accepted (**`0` rejected**, `100.00%` precision); `136` ambiguous/type-specific relocations honestly retained masked
- **Raw-equal bytes gained**: **`+975` B** (`10,482 -> 11,457 / 11,970` B, `95.71%` raw-equal across the 77 upgraded windows)
- **Negative & reversibility controls**:
  - `77 / 77` exact reversibility to `prior_candidate.source.body_sha256` when zeroing placed slots
  - `248 / 248` `+8`-byte destination shift controls rejected (first shifted copy per window preserved in `rejected.bin`)
  - `4 / 4` `+4`-byte jump-table shift controls rejected
  - `77 / 77` 1-bit flip controls rejected

## Reproduction & Verification

```bash
(cd research/work-items/RE-001-i3914-l1-shared-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3914-l1-shared-relocations/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_l1_shared_i3914_relocations_115.py
```
