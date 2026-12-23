# JSON readers of `BolePool` and its user states

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. RE-010 #3919 (exchange),
found while working on RE-009 #3923.

Question: which source facts make `#[derive(Deserialize)]` with the `serde_json` string reader give the borrow and lend
pool readers in both bands of JSON code?

## Result

Five complete unwind ranges, 36,190 bytes. Every byte outside the recorded relocation fields is equal (33,414 bytes are
raw-equal; the fields are not filled in). The four readers are 35,866 bytes. The fifth range is library code that the
same build emits for the index maps of the harness.

| Range | Bytes | Reader | Configuration |
| --- | ---: | --- | --- |
| 0x1f4fd20..0x1f53522 | 14,338 | `BolePool` struct, 22 fields | `first` |
| 0x407eed0..0x4082702 | 14,386 | `BolePool` struct, 22 fields | `second` |
| 0x1f955b0..0x1f9636b | 3,515 | `UserState` struct of the pool, 2 fields | `first` |
| 0x4093ea0..0x4094ccb | 3,627 | `UserState` struct of the pool, 2 fields | `second` |
| 0x2a34bd0..0x2a34d14 | 324 | hashbrown 0.15.2 `RawTable<usize>::with_capacity_in` (vendored crate) | `first` |

## Observations in #115

* Each pool reader has two callers: the `Locus` reader (0x1f7f099, 0x4113896) and one `SeqAccess::next_element`. The
  readers of its field types have the same two kinds of callers, for example 0x4039710 (`BackstopLiquidator`).
* 0x407fb69..0x407fbc9 stores a `BackstopLiquidator` over the empty option without a drop call, so the option's drop
  was inlined there and folded away.
* For `uobc`, 0x407fa6e..0x407fa9f copies all 24 bytes of the counter, the last four included. They are padding after
  the 20 bytes of `n` and the time. 0x4080e0a..0x4080e37 fills the default behind a branch. The other defaults around
  it are conditional moves.
* For `o` of the user state, 0x409469c..0x40946f4 copies only the 20 bytes and uses conditional moves.

## Rebuild

`harness.py` stages the harness of [RE-004-node115-token-info-decoders](../RE-004-node115-token-info-decoders/)
(independently written types, vendored crates), adds `bole.rs` and applies these edits:

* the reads are instantiated in the binary crate, away from the plain functions of the library;
* the default time is an associated constant, as chrono's `NaiveDateTime::UNIX_EPOCH` is
  (see [RE-010-alt-exchange-counters-epoch-const](../RE-010-alt-exchange-counters-epoch-const/));
* the counter `o` comes before the map in the user state;
* a time before 1970 is an error in `unix_millis`, as in
  [RE-009-node115-abci-exchange-misc-json](../RE-009-node115-abci-exchange-misc-json/);
* one read of one record that holds the pool, and by-value uses of two of its maps.

### Default of uobc

The default value of `uobc` must reach the visitor through a call that rustc's MIR inliner leaves and LLVM inlines
inside the unit. `bole.rs` gets that with an `#[inline]` function that takes the zero from the length of an empty list.
That body is a build device. The node's own function is unknown; only its value (0 and 1970-01-01) and this inlining
behaviour are supported by the code.

Build: rustc 1.95.0, `cargo build --release --offline --locked`, ThinLTO, 16 codegen units, overflow checks, prefixed
jemalloc. Only post-ThinLTO objects are read. `second` adds two users of the drop of `io::Error`.

## Controls

All three controls keep 0x2a34bd0, which does not depend on the pool.

* `derived`: `uobc` with the derived default. The pool reader is not reproduced, the user state is.
* `wide`: the same root is also read from bytes. The drop of the backstop option then has two users, stays a call, and
  the pool reader is not reproduced.
* `inline-epoch`: the default time written as a literal. The user state is not reproduced, the pool is.
* `replay.py --verify` flips one unmasked byte per window and requires a rejection. The unit test moves each extent by
  one byte in both directions.

## Limits

* Callee identity is only listed (`replay.py --callees`), by the labels other packets registered. Several of those
  labels name layout stand-ins.
* Field names are the serde names. The Rust type names of fields are the harness's own.
* `Locus` (0x1f7e100, 0x4112920), the caller, is not reproduced.

## Replay

```sh
P=research/work-items/RE-010-node115-abci-bole-pool-json
python3 $P/replay.py --build work/bole
python3 $P/replay.py --verify --rebuild work/bole
python3 $P/replay.py --control work/bole
python3 $P/replay.py --callees
python3 tools/run_tests.py --only tests/test_abci_bole_pool_json_115.py
```
