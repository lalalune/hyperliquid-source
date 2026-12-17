# RE-008 · Staking state decoders, second set (#3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RE-008-node115-staking-state-field-visitors lists the keys of each staking
record and asks which value types they decode. This packet answers that for the
records below by rebuilding the decoders. The checker is `census.py` of
RE-008-alt-state-decoders.

## Observations

* `Wei`, `Ntl`, `Sz` and `UsdcBigSpotNtl` are newtypes over a private integer
  type (`WeiPriv`, `NtlPriv`, `SzPriv`, `BigNtlPriv`) with a hand-written
  visitor. It decodes through `deserialize_any`, expects "u64 for WeiPriv",
  accepts non-negative signed integers, reports "invalid value {} for WeiPriv
  when visiting i64" otherwise, and accepts a sequence of one integer plus one
  ignored element. All 24 target instances (2,511 bytes) and 36 sequence
  methods (392 bytes) match.
* `Round`, `NRounds`, `VoteWeight`, `BridgeEpoch` and `Unvalidated` are plain
  derived newtypes over `u64`.

| Record | Fields as decoded |
|---|---|
| `ValidatorState` (3 fields) | `delegations: L1Map<User, u64-sized>`, `hot_user`, `cold_user: User` |
| `ValidatorState` (2 fields) | `total_delegated: Wei`, `delegator_to_epoch_delegation: L1Map<User, EpochDelegation>` |
| `EpochDelegation` | `current`, `lazy_min: Wei`, `lazy_epoch_round: Round` |
| `EpochValues<V>` | `initial_round: Round`, `round_to_val: L1Map<Round, V>` |
| `RetiredSigner` | `validator: CValidator`, `last_epoch_round: Round` |
| `PendingWithdrawals` | `queue: L1Map<Time, Vec<{user, wei}>>`, `user_to_total_withdrawal: L1Map<User, {wei, n}>` |
| `Vote` | `choice: {yes, no, abstain}`, `weight: VoteWeight` |

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 231 | 358,451 | 340,168 |
| staking | 22 | 132,896 | 125,660 |
| foundation | 87 | 65,711 | 61,545 |
| rust-core | 251 | 48,115 | 42,485 |
| rust-alloc | 50 | 18,030 | 16,564 |
| assets | 24 | 9,408 | 8,928 |
| Total | 665 | 632,611 | 595,350 |
<!-- /table -->

Same rules as the first packet. First-party credit needs one of the record's
own names among the equal constants. For a hand-written visitor the name is
taken from the `expecting` function behind the vtable the target refers to.

## Inference and limits

* Names of inner records without a serde name (`Withdrawal`, `TotalWithdrawal`,
  `Stake`, `Vote`) are ours.
* `PendingWithdrawals` matches one of three instances (0x334ed60). The other
  two have a different length.
* `Proposal`, `CValidatorProfile`, `Staking`, `CValidatorAction`,
  `CValidatorStakes`, `EpochTracker`, `EpochState` and `CValidatorState` are in
  the harness but differ from the target. They are not registered. `Proposal`
  and `CValidatorState` differ only in how the `Time` decoder is called.
* `DateTime` is a 12-byte stand-in for the calendar type. Dependency-tagged
  windows do not identify the node's type arguments.
* Relocation fields stay masked. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-staking-decoders
export CARGO_TARGET_DIR=$PWD/work/target-alt-staking RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

No captured program is executed.
