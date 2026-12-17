# RE-008 · Epoch trackers, staking links and shared state records (#3926, #3928, #3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Fifth set of MessagePack state decoders, checked with `census.py` of
RE-008-alt-state-decoders. It closes the `EpochTracker` gap that
RE-008-alt-vote-trackers listed as open.

## Observations

| Record | Fields as decoded |
|---|---|
| `EpochTracker<V>` | `epoch_values: {initial_round, round_to_val}`, `current: V`, `period`, `n_keep: usize`, `current_round: Round` |
| staking link | enum with `{staking_user}`, `{staking_user}`, `{trading_user}` and a unit variant (reader 0x17b57d0) |
| locked stake | `t`/`locked_until: Time`, `w`/`wei: Wei` |
| `EvmContract` | `Address`, `i8` |
| `Hardfork` | `version: u64`, `round: Round` |
| `{version, time}` | `version` is an optional 20-byte hash, `time: Time` |
| `DelayedActionId` | `height` behind a newtype, `tx_index: usize` |
| `ErrDurGuard` | `err_duration: Duration`, `first_err_time`, `last_err_time: Option<Time>` |
| `DeterministicEma` | `num`, `denom: f64`, `decay_duration: Duration`, `last_sample_time: Option<Time>`, `n_samples: usize` |
| `LatestValue<V>` | `t: Time`, `v: V`, read for `f64` and for `Px`; both share one key reader (0x18acaa0) |
| `GasAuction` | `bucket_guard`, `start_gas_wei`, `end_gas_wei: Option<Wei>`, `token`, `initial_gas_to_last_auction_gas_ratio: NonZeroU64`, `min_gas` |
| `TwapHeapKey` | `next_slice_time`, `user`, `twap_id` |

* `period` is a newtype over a non-zero integer (reader 0x33cb6f0 called at
  0x1c37fa0+0x541), so a state with a zero epoch length does not decode. The
  earlier packet read it as a plain integer and put the 48-byte difference down
  to register allocation; that was wrong.
* Account names nest twice: `User`, `CValidator` and `CSigner` wrap `Address`,
  which wraps the raw 20 bytes (0x17bf4a0 is 989 bytes, 0x17bfef0 is 821).
* The bridge staking map is keyed by the named newtype `BridgeValidator`
  (0x17c73a0), and `epoch_duration_seconds` is read as non-zero.
* `Px` is never zero: `None` is stored as 0 next to it (0x1a02170+0x271).

### The validator staking state (0x182ac30)

Its reader is rebuilt but not equal, and is not registered. These facts come
from the target itself:

* 26 fields in the order of the dispatch table at 0x182ac30+0xfc; the order is
  in `CStaking` in `harness/l/src/lib.rs`.
* `native_token_reserve` is optional: its slot holds 2 for unset, 0 for nil and
  1 for present (+0x16bc, +0x170d).
* Older snapshots without these fields get a tracker named
  "jail vote tracker" (0x3c3a010) for `jvt`, 1970-01-01 for `lsc`
  (+0x443a), 86,400 s for `gms` (+0x1721) and 864,000 s for `vms` (+0x1757).
  The two slots were told apart by the duplicate-field error each case raises
  (+0x7c6 leads to "gms").

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 98 | 141,103 | 133,837 |
| staking | 15 | 109,911 | 104,702 |
| foundation | 23 | 49,904 | 47,095 |
| evm | 3 | 22,488 | 21,521 |
| exchange | 3 | 22,377 | 21,318 |
| assets | 3 | 20,181 | 18,796 |
| abci | 3 | 16,065 | 15,102 |
| consensus | 3 | 15,582 | 14,630 |
| rust-core | 10 | 1,559 | 1,390 |
| rust-alloc | 3 | 1,518 | 1,518 |
| Total | 164 | 400,688 | 379,909 |
<!-- /table -->

First-party credit needs one of the record's own names among the equal
constants. Everything else that matches is tagged as a dependency.

## Inference and limits

* Struct names come from the "struct X with N elements" strings of the target,
  paired by field count and meaning, not through a reference from each reader.
  The locked stake, the `{version, time}` record, `GasMinimum`, the staking link
  and its variants have names of ours.
* Built but not equal, so not registered: the outer reader of `CStaking`,
  bridge `EpochState` and `Staking`, `CValidatorAction::Register`, and the
  trackers at 0x17dbc30 and 0x17f5f80.
* Dependency-tagged windows do not identify the node's type arguments.
* Relocation fields stay masked. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-epoch-records
export CARGO_TARGET_DIR=$PWD/work/target-alt-epoch RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
