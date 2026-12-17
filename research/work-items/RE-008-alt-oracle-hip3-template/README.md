# Node #115 Oracle, ReferenceOracle, Template, VaultRelationship::Parent & Clearinghouse Decoders (Wave 12)

Reconstructs Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
MessagePack (`rmp-serde 1.3.0`, `serde 1.0.229`, `rustc 1.95.0`) decoders for:
- `OraclePx` (`u/last_update_time`, `p/px`, `d/daily_px`), `OracleKindMap`, `OracleUpdates`, `ReferenceOracleKey`, `ReferenceOracleConfigs`, `MidToSpotOracleEmaTracker`
- `Template`, `ValidatorL1StreamTracker`, `StarUserState`
- `VaultRelationship::Parent { childAddresses }` inline struct variant
- Associated `L1Map` / `SeqMap` / `Vec` / `TupleVisitor` monomorphizations for `Oracle`, `ReferenceOracle`, `Hip3Schema`, `MainOrHip3`, `SettledOutcomeHistory`, and `Clearinghouse`.

All dependencies resolve strictly offline via `[patch.crates-io]` (`0` `crates.io` entries in `harness/Cargo.lock`).

## Summary

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 60 | 107,332 | 101,604 |
| assets | 12 | 55,551 | 52,570 |
| exchange | 7 | 41,514 | 39,174 |
| vaults | 15 | 35,646 | 33,072 |
| foundation | 43 | 29,417 | 27,403 |
| rust-core | 31 | 8,096 | 7,325 |
| rust-alloc | 9 | 3,348 | 3,087 |
| **Total** | **177** | **280,904** | **264,235** |

