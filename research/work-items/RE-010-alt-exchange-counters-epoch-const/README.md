# RE-010 · ExchangeCounters decoders with a const `Time` default (#3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The staking part list carried three 1,480-byte functions next to the
`EpochTracker` field visitors (`0x18370e0`, `0x2fbd070`, `0x480f4f0`). They
are not staking code. Each one has a single caller, the `ExchangeCounters`
MessagePack `any_inner`, and the body reads six one-byte integers, one
`AbstractionCounters` and one more integer: the derived
`ExchangeCounters::visit_seq` over the serde byte `SeqDeserializer`. The windows
are registered under `exchange`.

## Observations

* The harness of RE-008-alt-top-state-trackers builds this function at 1,387
  bytes. In #115 a missing `ac` takes the second `BucketCounter` time (12
  bytes) from a constant in `.rodata` at `0x5c8840`
  (`1a40f600 00000000 00000000`, 1970-01-01T00:00:00 in the packed chrono form).
  The old stand-in writes the same value as immediates instead.
* chrono 0.4.38 (`src/node115-base/vendor/chrono-0.4.38`) implements
  `Default for NaiveDateTime` as `Self::UNIX_EPOCH`, an associated const.
  Writing the stand-in `Default` the same way (the only source change, in
  `harness/l/src/lib.rs`) gives a 1,480-byte body equal to all three copies
  outside relocation fields.
* The same rebuild also matches the `ExchangeCounters` and
  `AbstractionCounters` `any_inner` instances, but RE-008-alt-pair-contexts
  registered those first (ids `node115-alt-pairctx-*`), so they are not
  counted here.
* Negative results from the scratch runs behind this packet: the unchanged
  harness gives 1,387 bytes for the visitor. Moving `ExchangeCounters` to a
  container-level `#[serde(default)]` gives 1,451 bytes. Neither is equal.
  These two scratch builds are not replayed in `offline.log`.

## Comparison

| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| exchange | 3 | 4,440 | 4,386 |

All 3 windows are newly registered. Relocation fields are masked and their
referents checked by `census.py` (operand check against #115); none were
filled from target values. `census.py --write` itself selects no window on
current main: every other equal body is already registered.

## Attribution

`census.py` credits a first-party window only when the record name appears
among its constants or error helpers. The three `visit_seq` bodies reference
no text (their only data operand is the epoch constant), so `census.py --write`
rejects them. `callers.py` adds them back under one narrow rule: every direct
call to the #115 address comes from a registered first-party window whose
label names the same record (here the `ExchangeCounters` `any_inner` of
RE-008-alt-pair-contexts). The test
rechecks that rule.

## Inference and limits

* `DateTime` is still a 12-byte stand-in for `chrono::NaiveDateTime`. The
  match shows the default comes from a constant, consistent with the chrono
  `UNIX_EPOCH`; it does not prove the crate.
* Other packets that use the old stand-in `Default` are unchanged. Records
  whose decoders fill a default `Time` may match better with this harness.
* No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-010-alt-exchange-counters-epoch-const
export CARGO_TARGET_DIR=$PWD/work/target-epoch-const RUSTFLAGS="-C symbol-mangling-version=v0 -C save-temps -C link-arg=-fuse-ld=lld"
cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --write $CARGO_TARGET_DIR/release/deps
python3 $p/callers.py $CARGO_TARGET_DIR/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_exchange_counters_epoch_const_115.py
```

`offline.log` holds the outputs. No captured program is executed.
