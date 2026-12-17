# RE-008-node115-consensus-identity-batch-32

Clean-room Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) byte-identity reconstruction packet for **6 previously unregistered first-party `consensus` (`#3926`) `.eh_frame` FDEs (`+3,539 B`)**:

- **Total matched FDEs:** `6` (`3,539 B`, `3,096 B` raw-equal = `87.48%`, `119` verified x86-64 relocations, `0` non-relocation diffs, `0` extent mismatches).
- **Tooling & Supply Chain:** `rustc 1.95.0` (`--target x86_64-unknown-linux-gnu --release --offline`, ThinLTO, `#![forbid(unsafe_code)]`, `0` `crates.io` registry entries in `harness/Cargo.lock`, using repository-vendored `serde_json 1.0.154` with `preserve_order`+`raw_value`+`unbounded_depth`, `rmp-serde 1.3.0`, `rmp 0.8.15`, `serde 1.0.229`, `tikv-jemallocator 0.6.0`).
- **Bodies SHA-256:** `fcf7a5ab2470a1f956100e8d6b9dffb71e15a837286eca4adf70ccffb9f1298e` (verified across 2 independent clean-room rebuilds under isolated empty `CARGO_HOME`).
- **Negative Controls:** All `3,063` non-relocation single-byte flips rejected, target SHA-256 tamper rejected, `proposer -> proposer_x` source-mutation rebuild rejected, zero `crates.io` registry entries, `#![forbid(unsafe_code)]` on all harness Rust files.

## Matched Windows

| Start VA | End VA | Size (B) | Raw-Equal (B) | Relocs | Diffs | Symbol / Semantics |
|---|---|---:|---:|---:|---:|---|
| `0x2cb1e00` | `0x2cb1ea1` | `161` | `145` | `4` | `0` | `SentryIps::deserialize (rmp_serde::Deserializer) (0x2cb1e00)` |
| `0x4ec8c00` | `0x4ec8e80` | `640` | `551` | `24` | `0` | `LogBlock::serialize (serde_json::value::Serializer) (0x4ec8c00)` |
| `0x4ec8e80` | `0x4ec930e` | `1166` | `1045` | `32` | `0` | `LogEvent::serialize (serde_json::value::Serializer) (0x4ec8e80)` |
| `0x4ec9dc0` | `0x4ec9ffe` | `574` | `487` | `23` | `0` | `RoundAdvanceReason::serialize (serde_json::value::Serializer) (0x4ec9dc0)` |
| `0x595f490` | `0x595f649` | `441` | `392` | `14` | `0` | `ConsensusEpochStakes::serialize (serde_json::value::Serializer) (0x595f490)` |
| `0x595f650` | `0x595f87d` | `557` | `476` | `22` | `0` | `ConsensusVotePayload::serialize (serde_json::value::Serializer) (0x595f650)` |

## Reproduction

```bash
python3 research/work-items/RE-008-node115-consensus-identity-batch-32/verify.py --self-test --rebuild --check-mutation
python3 -m unittest -v tests/test_consensus_identity_batch32_115.py
```
