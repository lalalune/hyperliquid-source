# RE-008-alt-book-user-state-decoders: `UserStateSerde` and `(User, BookUserState)` readers in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Twelve functions (67,500 bytes) compiled from this source equal #115 at every byte outside their relocated
fields (64,628 of those bytes are raw-equal). They are new windows.

| Function | Owner | Functions | Bytes each |
|---|---|---|---:|
| `rmp_serde` reader of `UserStateSerde<M>` (field names `b`, `r`, `U`, `u`) | `orderbook` | 0x194c500, 0x1a31200, 0x3157750, 0x31a8300, 0x4a20980, 0x4c02160 | 7,583 |
| `rmp_serde` row reader of `(User, BookUserState<M>)` (serde `TupleVisitor`) | `vendored-crates` dependency | 0x191f8e0, 0x1925700, 0x30cfe00, 0x32823e0, 0x4ab2f30, 0x4b17350 | 3,667 |

The `UserStateSerde` readers name their record in their own constants, so they are first-party `orderbook` code.
The row readers are serde tuple code that `rmp_serde` instantiates, so they are tagged as a dependency.

## What the source says (from #115)

Observed, from the call order on the sequence path of 0x194c500 and from the callees:

- `b`: `BTreeSet<BookOrderKey>` (BTreeSet readers, 730-byte `BTreeMap<BookOrderKey, SetValZST>` drop).
- `r`: `VecDeque<Oid>` (reader 0x18ea200 goes through the `VecDeque` visitor 0x1845830).
- `U`: `Option<L1Map<Oid, UntriggeredOrder<M>>>` (`Option` reader 0x22ac0d0 calls the map reader 0x197ea70).
- `u`: `L1Map<Oid, TriggerOrder<M>>`.

`BookUserState::deserialize` (0x23fade0, 84 bytes) calls a 317-byte `From` (0x2399cf0). When `U` is `None`, it
turns `u` into untriggered orders with `into_iter().map(..).collect()`. The `L1Map` `FromIterator` (0x2cfcad0)
collects a `Vec`, sorts it stably, drops repeated keys, and keeps at most 64 rows in the ring (otherwise a tree).
When `U` is set, `u` is dropped. Inferred: `BookUserState` holds `b`, `r: VecDeque<Oid>` and
`u: L1Map<Oid, UntriggeredOrder<M>>`. The `From` in the harness follows that shape. Its body has not been compared.

The harness is `RE-008-alt-order-tuple-decoders/harness` with these field types, the `From` conversion and an
`L1Map` `IntoIterator`/`FromIterator`.

## What was checked

`compare.py` uses `RE-008-alt-state-decoders/census.py`. It checks equal length, equal bytes outside
relocations, equal constants and jump tables, and that every call reaches a function start. It also compares each
directly called harness function with the one #115 calls at the same place. `census.py --write` records every
unregistered function of the build that is equal outside relocations (70 here). `select.py` keeps only the 12
functions listed in `plan.json`. The other 58 (drop glue and core/alloc generics) are not credited, because their
harness type names were not checked against #115. `offline.log` has the full output.

## What is still different

- `BookUserState::deserialize` is 84 bytes in #115 (a call to the out-of-line `From`) and 715 bytes here (`From`
  inlined).
- The `HexBytes` (`User`) key reader called by the row readers is 2,078 bytes in #115 and 2,083 here.
- In group 3 (0x4a20980, 0x4c02160), the `BTreeSet<BookOrderKey>` sequence reader is 2,126 bytes in #115 and
  2,310 here.
- In group 2, the drops of the result and of the `rmp_serde` error are compared as callees only.
- One call in each function goes to a function of another crate, which is not compared here.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-book-user-state-decoders/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-book-user-state-decoders/compare.py --check $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-book-user-state-decoders --write $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-book-user-state-decoders/select.py
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-book-user-state-decoders --register
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-book-user-state-decoders --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```
