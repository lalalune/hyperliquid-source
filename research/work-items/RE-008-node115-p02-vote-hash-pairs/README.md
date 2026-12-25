# RE-008 · pair visitor of the 32-byte vote hash rows (node #115)

- Component: `foundation`, dependency `vendored-crates` (serde_core 1.0.229 generic `TupleVisitor::visit_seq`, impl-serde 0.4.0 reader inlined)
- Issue: #11389 (vendored-crates part p02)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for the key type
- The binary was read as data and never executed.

## Result

Three 705-byte functions are `<TupleVisitor<H, ValueState<Validator, NoVoter, ()>> as Visitor>::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`,
the path rmp_serde takes when a two-element tuple arrives as a msgpack bin. One build of [harness](harness/l/src/lib.rs) gives a
body equal to all three outside relocation fields; the census operand check resolves every call and data field to the same place.

| Start | End | Bytes |
| --- | --- | ---: |
| `0x181cd10` | `0x181cfd1` | 705 |
| `0x2fa6150` | `0x2fa6411` | 705 |
| `0x47f3800` | `0x47f3ac1` | 705 |

2,115 bytes, 2,024 raw-equal (numbers in [offline.log](offline.log)). New windows; none of the extents was registered before.

## Observations

* Each function has one caller, inside the registered
  `any_inner::<TupleVisitor<Hash32, ValueState<Validator, NoVoter, ()>>>` windows of RE-008-alt-vote-trackers
  (`0x1b503f0`, `0x3050da0`, `0x49cda90`).
* The first element is read by inlined code that builds a visitor `{ ExpectedLen::Exact, &mut [u8; 32], 32 }` on the stack
  and calls its out-of-line default `visit_u8` (`0x3ee98d0` in the `0x2fa6150` copy); the second element calls the
  default `visit_u8` of the `ValueState` visitor directly (`0x367d130`).
* The RE-008-alt-vote-trackers harness (`Hash32`, read by a local copy of the hex visitor) gives 387 bytes with both element
  `deserialize::<U8Deserializer>` calls out of line (control 1). A separate key type read the same local way also gives
  387 bytes (control 2). With the key read through `impl_serde::serialize::deserialize_check_len` (impl-serde 0.4.0,
  vendored) the body is 705 bytes and equal. The registered `any_inner` caller is still equal with this key.

## Inferences and unknowns

* The value key `V` of `VoteTracker<ColdHardQuorumPolicy, UserNonce, V, Validator, NoVoter, ()>` is a 32-byte hash deserialized
  by impl-serde with `ExpectedLen::Exact`, as fixed-hash types (`H256`) do. Its name (`VoteHash` here) and the tracker it
  belongs to are not read from #115; the tracker record names (`TrackersB.one`) are the stand-ins of RE-008-alt-vote-trackers.
* The harness is RE-008-alt-vote-trackers with that key added (diff in `harness/l/src/lib.rs`, `harness/l/Cargo.toml`,
  `harness/Cargo.toml`, `harness/Cargo.lock`).
* Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

## Reproduce

rustc 1.95.0, ThinLTO, opt-level 3, overflow checks; dependencies locked in `harness/Cargo.lock`.

```sh
cd research/work-items/RE-008-node115-p02-vote-hash-pairs/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/vh RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd -
python3 research/work-items/RE-008-node115-p02-vote-hash-pairs/census.py --verify --rebuild $TMPDIR/vh/release/deps
python3 tools/run_tests.py --only tests/test_p02_vote_hash_pairs_115.py
```
