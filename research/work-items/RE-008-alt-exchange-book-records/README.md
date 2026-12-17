# RE-008 · Exchange, orderbook, TWAP, outcome, and state record MessagePack decoders (#3915/#3919/#3926)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Eighth set of MessagePack decoders, checked with `census.py` of
RE-008-alt-state-decoders. Built 100% offline with `rustc 1.95.0` and
zero `crates.io` registry dependencies (`[patch.crates-io]` wired exclusively
to existing vendored workspace crates under `src/*/vendor/`).

## Observations

Reconstructs clean-room Rust `serde::Deserialize` schemas for node #115
MessagePack state records across exchange (`OutcomeSpec`, `SettledOutcomeSpec`,
`QuestionSpec`, `SettledQuestionSpec`, `TokenGenesis`, `Annotation`,
`CloidTracker`, `UserCloidTracker`, `ReferrerState`, `ReferralState`,
`SubAccountTracker`, `VipFees`, `RateCurve`, `ReserveLegState`,
`UserTokenState`, `UserTokenLegState`, `BackstopLiquidatorTokenParams`,
`GossipPriorityGasAuction`, `SeqMap`), orderbook/TWAP (`Book`, `Books`,
`BookOrder`, `BookUserState`, `UserStateSerde`, `SpotUserState`, `Half`,
`Relationships`, `Trigger`, `TwapTrigger`, `TwapSchedule`, `TwapState`,
`WaitingTwap`, `TwapTracker`, `PositionMap`, `PriorityKey`,
`PriorityDequeEntry`, `AddCrossScaledVlm`, `ScaledAndRawVlm`), and shared
record helpers.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| exchange | 19 | 98,628 | 93,439 |
| assets | 12 | 74,061 | 69,916 |
| orderbook | 19 | 69,886 | 65,473 |
| foundation | 90 | 68,310 | 63,913 |
| fees | 12 | 68,130 | 64,444 |
| vendored-crates | 105 | 40,868 | 39,861 |
| risk | 27 | 38,547 | 36,115 |
| dex-registry | 5 | 32,651 | 30,952 |
| rust-alloc | 45 | 23,196 | 21,292 |
| consensus | 3 | 17,802 | 16,920 |
| vaults | 2 | 16,922 | 16,015 |
| rust-core | 83 | 14,807 | 13,025 |
| Total | 422 | 563,808 | 531,365 |
<!-- /table -->

First-party windows are credited only where `#115` operands or error helper
texts carry the record's own struct/variant name (`helper_texts` in
`census.py`). Library/dependency instantiations (`rust-core`, `rust-alloc`,
`vendored-crates`) are tagged separately as dependencies.

## Inference and limits

* Field names that are single letters are confirmed through compiled layout,
  field count, and operand equality rather than unique strings.
* Relocation fields stay masked. Dependency-tagged windows do not identify
  the node's type arguments. No progress gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-exchange-book-records
export CARGO_TARGET_DIR=$PWD/work/target-alt-exch-book RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
