# RE-008 · (Px, Level) pair readers of the order-book levels (node #115)

- Component: `foundation`, dependency `vendored-crates` (serde_core 1.0.229 `TupleVisitor` and rmp_serde 1.3.0 `any_inner` generics)
- Issue: #11389 (vendored-crates part p02)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for the price type
- The binary was read as data and never executed.

## Result

Twelve functions that read one `(Px, Level<M>)` row of an order-book side equal one build of [harness](harness/l/src/lib.rs)
outside relocation fields; the census operand check resolves every call and data field to the same place.

| Function | #115 starts | Bytes each |
| --- | --- | ---: |
| `TupleVisitor<Px, Level<M>>::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>` | 0x181f420, 0x1820340, 0x2f9b1c0, 0x2fa0c20, 0x47f12d0, 0x47f3120 | 551 |
| `rmp_serde::Deserializer<ReadRefReader<[u8]>>::any_inner::<TupleVisitor<Px, Level<M>>>` | 0x1a343f0, 0x1af7890, 0x3062270, 0x30d7d40, 0x4924f90, 0x4a08190 | 2,948 |

20,994 bytes (numbers and raw-equal counts in [offline.log](offline.log)). New windows; none of the twelve extents was
registered before. The six 551-byte functions are on the vendored-crates p02 part list; the six 2,948-byte callers were
allocated to other part lists (foundation, action-wire) and are registered here because the same build reproduces them.

## Observations

* Each `any_inner` is called from one registered `L1Map`/`SmallMap` row visitor of `(Px, Level<M>)` (for example
  `0x27d30e0`, `0x27dd7b0`, `0x37b8490`, `0x599a5d0`), and each 551-byte `visit_seq` is called only from one of these
  `any_inner` bodies (the msgpack bin branch).
* In #115 the price element is read inline: a zero byte gives `invalid_value(Unexpected::Unsigned(v), ..)` through
  `rmp_serde::decode::Error::custom`, any other byte is widened to 64 bits. That is the `uint_to_self` nonzero arm of
  serde_core 1.0.229 `impls.rs` for `NonZeroI64` (it passes `v`); the `NonZeroU64` arm passes the literal `0` and gives a
  555-byte body (control 2). The RE-001-node115-foundation-l1-map-serde-visitors harness, whose `Px` has a hand-written
  visitor, gives 432 and 2,778 bytes (control 1).
* With `Px` and its inner type both `#[serde(transparent)]` over `std::num::NonZeroI64` all twelve bodies are equal.
* `Level<PerpMarket>` and `Level<SpotMarket>` (and the two `Px` types) give byte-identical bodies, so one body is registered
  for both markets; the label says `M = PerpMarket or SpotMarket`. Which market each copy serves follows from its caller,
  not from these bytes.

## Inferences and unknowns

* The book price `Px` deserializes as a transparent wrapper of `NonZeroI64` (or is one); the names `Px`/`PxPriv` and the
  module are the harness's. The same change is applied to `UsdcPx` and `spot_qty::Px` (one macro); other windows of the
  source packet are not re-claimed here.
* The harness is RE-001-node115-foundation-l1-map-serde-visitors with only the `nonzero_qty!` macro changed (in
  `harness/l/src/lib.rs`).
* Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

## Reproduce

rustc 1.95.0, ThinLTO, opt-level 3; dependencies locked in `harness/Cargo.lock`. The final link ignores unresolved jemalloc
symbols; only the post-ThinLTO objects are compared.

```sh
cd research/work-items/RE-008-node115-p02-px-level-pairs/harness
RUSTFLAGS='-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps -C symbol-mangling-version=v0' \
  CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/pl cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
cd -
python3 research/work-items/RE-008-node115-p02-px-level-pairs/census.py --verify --rebuild $TMPDIR/pl/x86_64-unknown-linux-gnu/release/deps
python3 tools/run_tests.py --only tests/test_p02_px_level_pairs_115.py
```
