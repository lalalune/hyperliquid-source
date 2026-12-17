# Node #115 Vault, Reference Oracle, Perp Asset Metadata & Template Decoders (Wave 11B)

Reconstructs Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
MessagePack (`rmp-serde 1.3.0`, `serde 1.0.229`, `rustc 1.95.0`) decoders for:
- `PerpAssetInfo` (`Normal`-first `MarginMode` enum order)
- `ReferenceOracleConfig` (`0.05` default `r`)
- `TemplateRole` (`StandaloneOutcome`, `Question`, `QuestionOutcome`)
- `VaultOwnership`, `VaultUserState`, `VaultRelationship`, `Vault`
- `AbstractionReturns` & `UserStates` map/seq helpers

All dependencies resolve strictly offline via `[patch.crates-io]` (`0` `crates.io` entries in `harness/Cargo.lock`).

## Summary

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| assets | 8 | 43,666 | 40,966 |
| vendored-crates | 19 | 34,190 | 32,601 |
| exchange | 3 | 16,680 | 15,824 |
| foundation | 9 | 7,185 | 6,781 |
| rust-core | 10 | 2,334 | 2,077 |
| rust-alloc | 1 | 403 | 369 |
| **Total** | **50** | **104,458** | **98,618** |

