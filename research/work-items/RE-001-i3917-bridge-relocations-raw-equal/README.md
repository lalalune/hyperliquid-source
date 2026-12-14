# RE-001 · Node #115 `bridge` Independent Relocation Placements (69 First-Party FDEs -> 100% Raw-Equal)

- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs` & `l1/src/bridge_request.rs`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: Static ELF analysis and relocation placement only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Upgrades 69 existing first-party `bridge` windows (`13,074 B`) from relocation-qualified (`0` raw-equal) to **69/69 100.00% raw-equal (`relocations: null`)**. Zero new coverage extent, zero dependency drift, `identity` gate remains `false`.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **172** placed relocation fields is independently derived without reading the target window's native displacements:

| Category | Windows | Bytes | Relocations Placed | Independent Derivation Basis |
| --- | ---: | ---: | ---: | --- |
| `visitor_expecting` (`Bridge2`, `EthEventId`, `UserAndUsd`, `DestinationAndUsd`, `PendingWithdrawals`, `TotalWithdrawal`, `BridgeValidatorSet`, `VoteEthDepositAction`, `ValidatorSignWithdrawalAction`, `FinishedDeposit`, `DepositVoteStats`, `EventType`, `BridgeEpoch`, `BridgeValidator`, `DestinationChainId`, etc.) | 54 | 1,350 B | 54 `PC32` | Unique 1-hit `.rodata` singleton per label (18/18 labels, excluding `" with "` element-count strings) |
| `wave4_field_visitor` (`Bridge2::FieldVisitor::visit_bytes` ×3, `Bridge2::FieldVisitor::visit_str` ×5, `EthEventId::FieldVisitor::visit_str` ×5) | 13 | 11,526 B | 101 `PC32` | Blind `.rodata` instruction-boundary jump-table scan (13/13 unique 1-hit tables: 32-cell, 12+19-cell, 32-cell) + unique 16-byte-aligned `.rodata.cst16` (`< 0x458000`) singleton scan for all 15 SIMD field-name chunks |
| `display_fmt` (`BridgeRole::fmt` `0x457cf20`, `BridgeEventVariant::fmt` `0x44e5f40`) | 2 | 198 B | 9 `PC32` + 8 `GOTPCREL` | Unique `"LockerFinalizer"` & `"RequestedValidatorSetUpdate"` singletons + blind 6-cell `.rodata` jump-table scan (`0x7d0160`) + nearest contiguous 5-variant block (`0x7d0b30`) + GOT slot `0x64df720` (`core::fmt::Formatter::write_str`) independently recovered from non-bridge `Display::fmt` witnesses (`0x5aab090`, `0x5b56320`) |
| **Total** | **69** | **13,074 B** | **172** | **69/69 100.00% raw-equal (`0` remaining relocations)** |

## Negative Controls & Reversibility

- **Reversibility (69/69)**: restoring every placed 4-byte field recovers the exact original unlinked compiler bytes (`prior_candidate.source.body_sha256`) byte-for-byte.
- **+8 displacement shift (172/172)**: shifting any placed destination by `+8` fails raw equality.
- **+4 jump-table shift (22/22)**: shifting any jump-table placement by `+4` fails raw equality.
- **1-bit body flip (69/69)**: flipping byte 0 of any placed body fails raw equality.
- **Target digest check**: `rebuild.py` authenticates `artifacts/node/115/hl-node` SHA-256 before reading any bytes.

## Limitations

- Covers 69 of the existing first-party `bridge` windows (`13,074 B`). Remaining masked relocations in the other `bridge` windows (e.g. `.text` `serde::de::Error` / `Bridge2::serialize` callees and `.data.rel.ro` field-name slice tables) and unmatched `bridge` FDEs remain open for subsequent batches.
- All 69 original unlinked registry entries are preserved intact in `previous.json` and inline under `prior_candidate`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3917-bridge-relocations-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-relocations-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_relocations_raw_equal_115.py
```
