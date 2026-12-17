# RE-008-alt-order-tuple-decoders: `(Oid, TriggerOrder)` and `(Oid, UntriggeredOrder)` row readers in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Twelve functions (31,920 bytes) compiled from this source equal #115 at every byte outside their relocated fields.
They are new windows. Each is serde `TupleVisitor` code that `rmp_serde` instantiates for one map row of an
order type, so it is registered as the `vendored-crates` dependency.

| Row type | Functions | Bytes each |
|---|---|---:|
| `(Oid, TriggerOrder<M>)` | 0x19a7270, 0x1abf940, 0x328c360, 0x3318180, 0x48fbb90, 0x496ce00 | 2,645 |
| `(Oid, UntriggeredOrder<M>)` | 0x19f7790, 0x1afddf0, 0x3049590, 0x32585f0, 0x48f8330, 0x4be0ef0 | 2,675 |

## What changed in the source

The harness is `RE-008-alt-walked-map-decoders/harness` with `OrderCore<M>` (and the `Market` bounds) taken
from `RE-008-fam-a-order-decoders`, whose `TriggerOrder` reader 0x1915d20 already matches #115:
`sz: Option<M::Sz>`, `priority_rate: Option<PriorityRate>` and `tif` without a default. With the older
`OrderCore` the rows were 8 bytes smaller, and the only differences were the copy lengths (0xc8 here, 0xd0 in #115)
and the stack frame.

## What was checked

`compare.py` uses `RE-008-alt-state-decoders/census.py`: equal length, equal bytes outside relocations, equal
constants and jump tables, and calls that reach a function start. It also compares each directly called harness
function with the one #115 calls at the same place. `offline.log` has the full output.

## What is still different

- The `UntriggeredOrder` enum reader that the row readers call is 656 bytes in groups 1 and 3 and 710 bytes in
  group 2 of #115, and 638 bytes here.
- In group 2 (0x3049590, 0x32585f0, 0x328c360, 0x3318180), the drops of the row result (132/169 bytes) and of the
  `rmp_serde` error (56 bytes) differ outside relocations.
- One call in each function goes to a function of another crate, which is not compared here.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-order-tuple-decoders/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-order-tuple-decoders/compare.py --check $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-order-tuple-decoders --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```
