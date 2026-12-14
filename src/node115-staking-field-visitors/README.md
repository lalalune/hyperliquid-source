# `node115-staking-field-visitors`

Independently authored, dependency-free, `#![forbid(unsafe_code)]` Rust for the serde
field-identifier visitors of the node #115 staking state records
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Each module matches one record's map keys to its fields in declaration order and skips
unknown keys. Records covered: `CStaking`, `Staking`, `Proposal`, `CValidatorProfile`,
`EpochTracker`, `CValidatorState`, `EpochState`, the two `ValidatorState` records,
`EpochDelegation`, `CValidatorStakes`, `PendingWithdrawals`, `RetiredSigner` and
`Delegations`.

Compared against the target by
`research/work-items/RE-008-node115-staking-state-field-visitors/verify.py`: 60 complete
`.text` FDEs, 37,422 bytes, all relocation-qualified, with every relocation field resolved
and its referenced data compared. This is a bounded part of the staking component; it
closes no component gate.

```sh
cargo test --offline --locked --manifest-path src/node115-staking-field-visitors/Cargo.toml
python3 research/work-items/RE-008-node115-staking-state-field-visitors/verify.py --self-test
```
