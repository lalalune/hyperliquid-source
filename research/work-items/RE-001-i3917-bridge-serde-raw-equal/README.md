# RE-001 · Node #115 `bridge` Serde `visit_str` & `visit_bytes` Independent Relocation Placements (50 First-Party FDEs -> 100% Raw-Equal)

- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs` & `l1/src/bridge_request.rs`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: Static ELF analysis and relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades **50** existing first-party `bridge` Serde `visit_str` / `visit_bytes` windows (`22,731 B`, disjoint from Batch 2's 69 windows) from relocation-qualified (`0` raw-equal) to **50/50 100.00% raw-equal (`relocations: null`)**. Zero new coverage extent, zero dependency drift, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **320** placed relocation fields across all 50 windows is derived independently without reading the target window's native displacements:

1. **`.plt` (35 sites)**: `_Unwind_Resume@plt` (`0x63f0a50`), resolved directly from `.rela.plt` + `.dynsym` + `.plt` stub matching.
2. **`.got` (105 sites)**: `alloc::string::String::from_utf8_lossy` (`0x64df640`, 35 sites) and `__rust_dealloc` (`0x64df4a0`, 70 sites), independently recovered from non-bridge `orderbook` witness `node115-fp-serde-23bc530`.
3. **`.text` (50 sites)**: All 10 CGU-scoped `serde::de::Error::{unknown_field, unknown_variant}` callees (`rmp` CGUs 0/1/2 + `json` CGUs 0/1), independently recovered from 10 non-bridge witnesses in `risk`, `action-wire`, `constants`, and `orderbook`, selected solely by caller CGU address band (`<0x3800000`, `0x3800000..0x5000000`, `>=0x5000000`).
4. **`.data.rel.ro` (50 sites)**: All 7 bridge `FIELDS`/`VARIANTS` `&[&str]` tables (`BridgeEvent`, `BridgeWithdrawalRequest`, `BridgeDepositRequest`, `VoteEthFinalizedValidatorSetUpdateAction`, `VoteEthDepositAction`, `validatorSet+signature`, `validatorSet`), uniquely located via `.rela.dyn` `R_X86_64_RELATIVE` addends inside each caller's CGU `.data.rel.ro` band.
5. **`.rodata` (80 sites)**: Blind instruction-boundary jump-table scan using switch bounds read directly from the compiler's own bytes (`cmp reg, imm`), plus unique 16-byte-aligned `.rodata.cst16` (`< 0x458000`) singleton scan for all 10 `BridgeEvent` SIMD chunks.

## Negative Controls & Reversibility

- **Reversibility (50/50)**: restoring every placed 4-byte field recovers the exact original unlinked compiler bytes (`prior_candidate.source.body_sha256`) byte-for-byte.
- **+8 displacement shift (320/320)**: shifting any placed destination by `+8` fails raw equality.
- **+4 jump-table shift (30/30)**: shifting any jump-table placement by `+4` fails raw equality.
- **1-bit body flip (50/50)**: flipping byte 0 of any placed body fails raw equality.
- **Target digest check**: `rebuild.py` authenticates `artifacts/node/115/hl-node` SHA-256 before reading any bytes.

## Limitations

- Covers 50 existing first-party `bridge` Serde `visit_str`/`visit_bytes` windows (`22,731 B`). Together with Batch 2 (`69` windows / `13,074 B`), `119` existing first-party `bridge` windows (`35,805 B`) achieve 100% raw-equal identity. The remaining 17 existing `bridge` windows (`Bridge2`/`EthEventId`/`VoteEthDepositAction` serializers and `UserAndUsd`/`DestinationAndUsd` `visit_seq`), plus unmatched `bridge` business/ABI/serializer FDEs, remain open for subsequent batches.
- All 50 original unlinked registry entries are preserved intact in `previous.json` and inline under `prior_candidate`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3917-bridge-serde-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-serde-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_serde_raw_equal_115.py
```
