# RE-008-alt-walked-map-decoders: `TwapTracker` and `LocusMisc` MessagePack decoders in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Seven functions (52,633 bytes) of `rmp_serde::Deserializer::any_inner` compiled from this source equal #115
at every byte outside their relocated fields. They are new windows.

| Type | Component | Functions | Bytes each |
|---|---|---|---:|
| `TwapTracker` | orderbook | 0x1909810, 0x1c0a6c0, 0x48d49d0, 0x48fa0e0 | 6,832 |
| `LocusMisc` | exchange | 0x19664b0, 0x328f250, 0x48f2e00 | 8,435 |

The same build also gives equal bodies for the six `Trigger` readers (3,567 bytes each) that
`RE-002-node115-harness-rematch-01` registered earlier without naming the type. They are already
registered, so this packet adds no window for them.

## What changed in the source

The harness is a copy of `RE-008-alt-spot-evm-outcome/harness` with three edited lines:

- `l/src/lib.rs`: every `BTreeMap<K, V>` behind an `L1Map` is also iterated by value somewhere in the crate
  (`walk::<K, V>`, kept alive through the visitor vtable). The B-tree iterator then has a second user, so LLVM
  inlines the small map drop into the drop glue. Without it the drop stays a call. Which maps #115 really iterates
  by value, and where, is not established; this line only reproduces the effect.
- `l/src/book.rs`: the short name of `Trigger.is_market` is `m`, as in #115, not `i`.
- `l/src/exch.rs`: the default of the `apw` field is the constant `Duration(0.4)`.

## What was checked

`compare.py` uses `RE-008-alt-state-decoders/census.py`: equal length, equal bytes outside relocations, equal
constants and jump tables, and calls that reach a function start. It also compares each directly called harness
function with the one #115 calls at the same place. `offline.log` has the full output.

## What is still different

- `TwapTracker`: 3 of 38 direct calls reach the drops of its two outer user maps, which are 1,065 bytes in #115
  and 1,049 bytes here.
- `LocusMisc` at 0x328f250: 8 of 45 direct calls reach two functions that differ outside relocations, the drop of
  its own result (235 bytes) and the `rmp_serde` error drop (56 bytes). The other two copies have no different callee.
- `Trigger` at 0x321eb00 and 0x32ae180: 6 of 21 direct calls differ, the same error drop and the `TpSl` reader
  (549 bytes in #115, 509 bytes here).
- One call in each function goes to a function of another crate, which is not compared here.
- Type and field names come from strings in #115; names without a string are ours.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-walked-map-decoders/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-walked-map-decoders/compare.py --check $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-walked-map-decoders --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```
