# RE-001: node115 First-Party Wave 9 Logic Consolidation

- Component IDs: 13 verified first-party components
- Target: node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`
- Claim status: observation (clean-room `#![forbid(unsafe_code)]` Rust rebuilds authenticated via `tools/byte_progress.py::compare`; no target execution)

## Summary

Consolidates **94 strictly disjoint pure first-party `.text` FDE windows (+46,579 bytes, 0 raw-equal, 0 relaxed)** across **13 components** (`node115-fp-w9-*`) from 8 landed Phase 9 peer first-party business-logic packets:

- `RE-010-node115-action-dispatch-logic-byte-matches`: 19 windows / 20,712 B
- `RE-015-node115-stream-f-logic-wave3-byte-matches`: 20 windows / 4,768 B
- `RE-009-node115-storage-abci-logic-wave3-byte-matches`: 4 windows / 4,362 B
- `RE-009-node115-storage-abci-logic-wave2-byte-matches`: 7 windows / 3,990 B
- `RE-005-node115-transport-runtime-logic-wave3-byte-matches`: 8 windows / 3,893 B
- `RE-008-node115-consensus-bincode-decode-and-staking-byte-matches`: 16 windows / 3,871 B
- `RE-007-node115-risk-exchange-vaults-logic-wave2-byte-matches`: 11 windows / 2,919 B
- `RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches`: 9 windows / 2,064 B

| Component | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `action-dispatch` | 19 | 20,712 | 0 |
| `abci` | 9 | 7,247 | 0 |
| `node-runtime` | 8 | 3,893 | 0 |
| `info-api` | 18 | 3,764 | 0 |
| `consensus` | 14 | 3,188 | 0 |
| `exchange` | 8 | 2,350 | 0 |
| `assets` | 6 | 1,560 | 0 |
| `storage` | 2 | 1,105 | 0 |
| `evm-rpc` | 1 | 856 | 0 |
| `staking` | 2 | 683 | 0 |
| `risk` | 3 | 569 | 0 |
| `orderbook` | 3 | 504 | 0 |
| `bridge` | 1 | 148 | 0 |
| **Total** | **94** | **46,579** | **0** |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-first-party-wave9-consolidation/consolidate.py --verify
(cd research/work-items/RE-001-node115-first-party-wave9-consolidation && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_wave9_consolidation_115 -v
```

## Owner correction (2026-12-19, risk lead, #3916)

0x3692f30 (248 B, `BoleUserState::leg_shares`) moves from `risk` to `l1-shared`. Its label cites
`l1/src/bole/user_state.rs`, and RE-001 settles that file under `component:l1-shared` (own-location rule, double-claims.tsv;
the window is listed in RE-001 proposed-moves.tsv). Its own code has no Location, and its three callers have no window.
Bytes and window id are unchanged.
