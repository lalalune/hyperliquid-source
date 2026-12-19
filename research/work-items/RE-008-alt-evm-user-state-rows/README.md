# RE-008-alt-evm-user-state-rows: `(User, EvmUserState)` row readers in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Six functions (11,805 bytes) compiled from this source equal #115 at every byte outside their relocated fields
(11,324 of those bytes are raw-equal). They are new windows. They are serde `TupleVisitor` code that `rmp_serde`
instantiates for one map row, so they are registered as the `vendored-crates` dependency.

| Function | Functions | Bytes each |
|---|---|---:|
| `rmp_serde` row reader of `(User, EvmUserState)` | 0x1993300, 0x32ca1e0, 0x491d0d0 | 3,457 |
| `TupleVisitor<User, EvmUserState>::visit_seq` | 0x181eb70, 0x2fa8aa0, 0x47fd4d0 | 478 |

Each row reader calls the `visit_seq` listed beside it (0x1993300 to 0x181eb70, 0x32ca1e0 to 0x2fa8aa0,
0x491d0d0 to 0x47fd4d0).

## What the source says

`EvmUserState` comes from `RE-001-node115-evm-user-map-27c94d0`: four fields with the one-byte wire names `g`,
`t`, `b` and `T` (`T` is a `Time`), a 56-byte `(User, EvmUserState)` row, and a container-level default. That
packet found that 0x1993300 calls the `EvmUserState` reader 0x18f40c0 and that the parent map reader
0x27dd4c0 is reached from `rmp_serde` 0x18c08a0. The field types (`u64`, `usize`, `bool`, `Time`) remain
layout hypotheses. The row readers depend only on the size, the drop and the out-of-line value reader, and those
agree. The `EvmUserState` reader built here is 5,636 bytes, the same length as 0x18f40c0, and the comparison
reports it as an equal callee. 0x18f40c0 is already registered by another packet and is not credited here.

The harness is `RE-008-alt-book-user-state-decoders/harness` with `EvmUserState` added to `l/src/book.rs` and
`L1Map<User, EvmUserState>` instantiated there.

## What was checked

`compare.py` uses `RE-008-alt-state-decoders/census.py`. It checks equal length, equal bytes outside
relocations, equal constants and jump tables, and that every call reaches a function start. It also compares each
directly called harness function with the one #115 calls at the same place. It writes `bodies.bin` and
`census.json` for the functions listed in `plan.json` only. `offline.log` has the full output.

## What is still different

- The `HexBytes` (`User`) key reader that the row readers call is 2,078 bytes in #115 and 2,083 here.
- In 0x32ca1e0 (group 2), the drops of the result and of the `rmp_serde` error are compared as callees only.
- One call in each row reader goes to a function of another crate, which is not compared here.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-evm-user-state-rows/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-evm-user-state-rows/compare.py $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-evm-user-state-rows --register
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-evm-user-state-rows --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```
