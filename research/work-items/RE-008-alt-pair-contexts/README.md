# RE-008 · Map rows and set members of the exchange state decoder (#3929)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
rmp-serde 1.3.0 `Deserializer<ReadRefReader<[u8]>>::any_inner` bodies whose
visitor is a map row `(K, V)`, a set or a small record. The record types come
from RE-008-alt-spot-evm-outcome. This packet adds the rows and records that
no earlier harness instantiated and compares with `census.py` of
RE-008-alt-state-decoders.

## Observations

Fourteen of the fifteen bodies match at three addresses in #115, once per copy of the
state decoder. The `BTreeSet<AbstractionKind>` body matches at two, 0x1aea270 and
0x329edf0; no third copy was found.
[offline.log](offline.log) lists the callees and text operands of one copy of each.

| First copy | Bytes | Visitor built here | Basis in #115 |
|---|---:|---|---|
| 0x1b03a10 | 3,029 | row `(CValidator, ValidatorState)` | name `CValidator` at +0x1b9, call to the 5,835-byte two-field `ValidatorState` reader 0x1c3e1f0 |
| 0x1a9dc10 | 3,097 | row `(CValidator, bool)` | name `CValidator` at +0x1cb, primitive reader 0x26328c0 |
| 0x1b66020 | 3,122 | row `(User, ())` | address reader 0x1a03ff0, unit reader 0x1adafa0 |
| 0x1afa960 | 3,256 | row `(User, Vault)` | call to 0x1aec430, which refers to "struct Vault with 13 elements" |
| 0x1b75380 | 3,276 | row `(User, AbstractionCounters)` | call to 0x1921060, whose field matcher is that of `AbstractionCounters` |
| 0x1be8310 | 3,317 | row `(User, BoleUserState)` | call to 0x1bca8a0, "struct UserState with 2 elements", fields `t`/`token_to_state` and `o` |
| 0x1c099d0 | 3,305 | row `(User, LatestValue<_>)` | call to the `LatestValue` reader 0x1bea3c0 |
| 0x1aea270 | 2,216 | `BTreeSet<AbstractionKind>` | enum reader 0x17b7f20 |
| 0x1be9010 | 5,035 | record `Point` | "struct Point with 2 elements", fields `o`, `p` |
| 0x1bb56c0 | 5,316 | `VecDeque<(Time, OracleSnapshot)>` | "struct OracleSnapshot with 1 element" in 0x184dec0, field reader 0x19bc3a0 calls the `Vec<OracleKindMap<OraclePx>>` reader 0x268ada0 |
| 0x1ab02f0 | 2,192 | row `(Date, Wei)` | out-of-line `Date` reader 0x17e3120 (name `Date`), which calls chrono `NaiveDateVisitor::visit_str` 0x2ce1990; name `Wei` passed to 0x17e0a70 |
| 0x1bca8a0 | 6,208 | record `BoleUserState` | "struct UserState with 2 elements"; the first sequence element is read by the `BucketCounter` reader 0x19e4e10, the second by the map reader 0x18f9fc0 |
| 0x1bfd160 | 9,458 | record `ExchangeCounters` | field matcher 0x2ba8420, `AbstractionCounters` reader 0x1921060 |
| 0x1a90990 | 5,932 | record `OpenOrderTracker` | "struct OpenOrderTracker with 1 element", field name `user_to_data` compared byte by byte, map reader 0x1b65690 |
| 0x1b486b0 | 11,857 | record `SettleOutcomeArgs` | called by the `OutcomeDeployOperation` variant visitor 0x2884690 at +0x1d3; names `details`, `nameAndDescription` |
| 0x1b44f30 | 5,239 | record `AbciStateDe` | "struct AbciStateDe with 1 element", field name `exchange` compared as one 8-byte word; called by 0x26a3610, 0x422e410 and the ABCI state decoding thread body 0x4d99190 (copies 0x3266520, 0x4bacee0) |
| 0x1c2bdd0 | 5,352 | `BTreeSet<(Address, Time)>` | only caller the row `(User, BTreeSet<(Address, Time)>)` 0x1ad33f0 at +0x4c6; calls `BTreeMap<(Address, Time), SetValZST>::insert` 0x243d6e0 and the byte-sequence visitor 0x1848a10 (copies 0x3273980, 0x49b6ea0) |

* `Delegations.validator_to_state` is keyed by `CValidator`, not by `User` as in
  the earlier harnesses: 0x1b03a10 passes the ten-byte name `CValidator`.
* `AbstractionKind` is `Perp`, `Spot`, `Token`, `Pdi` with one value each, then
  `ActivateDexAbstraction`, `ActivateUnifiedAccount`, `AllBoleTokens`. The names
  and their order are read from the matcher 0x23c65f0, the payload types from
  the newtype names passed in 0x23c41f0.
* `Point` is `{ o: Option<u64>, p: Px }`. A missing first element decodes as
  `None` (0x180c420+0x19), so `o` has a default.

* `OracleSnapshot` is `{ pxs2: Vec<OracleKindMap<OraclePx>> }`: the deque body
  scales the element count by 96 (`shl 5` after `*3`), three 32-byte `OraclePx`.
  The 40-byte deque element is `(Time, OracleSnapshot)`, see the drop 0x1885bd0.
* `BoleUserState` declares `o` (a `BucketCounter`) before `t`/`token_to_state`:
  its sequence visitor 0x1814250 reads the counter first.
* A missing `Time` defaults to `chrono::NaiveDateTime::UNIX_EPOCH`. #115 copies
  the 12-byte constant (date word 0xf6401a, zero time) where it is needed; with a
  `Default` that builds the fields one by one, `BoleUserState` and
  `ExchangeCounters` schedule the date move differently. The harness models
  `NaiveDateTime { date, time: NaiveTime { secs, frac } }` with that constant.
* `Date` wraps `chrono::NaiveDate`, read from text through chrono 0.4.38
  `NaiveDateVisitor::visit_str` (0x2ce1990). The harness keeps that visitor
  out of line; with a numeric `Date` the row body inlines the date reader.
* `SettleOutcomeArgs.settle_fraction` is read through a string newtype
  (`FpDecimalString` here). With a plain `String` the body is the same size, but
  two register copies at +0x1347 come out in the other order. The three copies
  (0x1b486b0, 0x33b4fe0, 0x4a4c0b0) were registered first by
  RE-008-alt-state-type-decoders, so this packet does not count them.
* `AbciStateDe` is `{ exchange: Box<Exchange> }`. Its reader calls the
  exchange reader 0x199ce60 (22,950 bytes) with `allow_bytes` false, tests the
  result tag as a 32-bit word against 2, copies 0x27a8 bytes and boxes them
  with alignment 8. `Exchange` here is a stand-in with only that size, a
  four-byte niche at offset 0 and drop glue that stays out of line, is called
  directly and may unwind (#115 calls drop glue at 0x18802e0 and 0x2c881e0).
  A non-generic `Drop::drop` gives the same instructions but calls it through
  the GOT (three 6-byte calls); drop glue that cannot unwind changes the
  cleanup blocks. The real exchange fields are not modelled.
* `OpenOrderTracker` has a single field `user_to_data` without a short name.
* The `BTreeSet<(Address, Time)>` reader 0x1c2bdd0 has the `(Address, Time)`
  element reader (tuple `any_inner` and its `any_num`) inlined; it makes no call
  to an out-of-line `SeqAccess::next_element::<(Address, Time)>`. In the harness
  that function had a second user, `AgentTracker.user_to_pending_agent_removals`
  (`SeqMap<User, (Address, Time)>`), stayed out of line, and the body was 2,225
  bytes. The harness now reads those rows through a stand-in tuple struct
  `PendingRemoval(Address, Time)`. This is a build device: the real type of that
  field is not established here. With it the reader is 5,352 bytes and equal
  outside relocations at all three addresses; the 58 windows registered before
  still verify against the new objects (offline.log).
* The compared objects come from the full harness. With only these roots
  (feature `only-pairs`) `Time::deserialize` has few callers and is inlined,
  while #115 calls it out of line (0x269ee20, 17 bytes), so the deque body differs.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 36 | 113,349 | 107,612 |
| exchange | 6 | 55,959 | 53,871 |
| orderbook | 3 | 17,796 | 16,883 |
| abci | 3 | 15,717 | 14,681 |
| rust-alloc | 9 | 4,652 | 4,360 |
| foundation | 2 | 1,718 | 1,624 |
| rust-core | 2 | 786 | 750 |
| Total | 61 | 209,977 | 199,781 |
<!-- /table -->

Only windows that were not registered before are counted; census.json
records the extents skipped as already registered. The same build also
reproduces bodies from other part lists, copies of the shapes solved here:
the `AbstractionCounters` reader (0x1921060, 0x333eef0, 0x4b813b0) and other
`Date` rows (0x195b020, 0x32bcba0, 0x4ac6740; 0x1a13720, 0x1bd5ae0, 0x31f91f0,
0x3224a30, 0x49cf0f0, 0x4a576b0). They were still uncompared on main, so they
are registered here. [leave.py](leave.py) can drop windows by start address
before registration; it was not used for this census. Main has since
re-pointed the three `OpenOrderTracker` windows to RE-006-open-orders-1a90990,
so the orderbook row is no longer credited to this packet.

## Inference and limits

* The key of a row other than `CValidator` is a 20-byte address. `User`,
  `Address` and a bare address give the same code, so the choice is ours.
* Type arguments behind an equal body are layout stand-ins unless the table
  names a string. Call targets are checked as function starts only.
* Relocation fields stay masked. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-pair-contexts
export CARGO_TARGET_DIR=$PWD/work/target-alt-pairs RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

census.json was produced with `census.py --packet $p --write DEPS`, then `--register`.

The build ends with a link error, because the `_rjem_*` allocator symbols are
left undefined. The compared objects are written before that step. Needs
pyelftools and binutils c++filt. No captured program is executed.
