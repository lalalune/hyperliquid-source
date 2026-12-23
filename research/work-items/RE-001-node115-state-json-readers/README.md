# RE-001 · JSON readers of node state records (#3906)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The `serde_json` string-reader copies of state record decoders. The library is
the one of `RE-008-alt-spot-evm-outcome` with its entry point switched to
`serde_json::from_str`, plus the changes listed below.

## Observations

| Function | Bytes | Raw-equal | Reader | Component |
|---|---:|---:|---|---|
| 0x1ee7330 | 8,583 | 8,082 | `PerpDex` struct | exchange |
| 0x1eb6b60 | 6,496 | 5,998 | `EpochTracker<CValidatorStakes>` struct | staking |
| 0x1ee2080 | 5,878 | 5,451 | `LocusMisc` struct | exchange |
| 0x1eaa1c0 | 4,190 | 3,890 | `ValueState<Validator, CValidator, ()>` visitor | foundation |
| 0x1e096c0 | 1,758 | 1,579 | `SetUsdcEvmContract` struct variant (`l`) | action-wire |
| 0x1da1fe0 | 360 | 312 | drop of `Result<SeqMap<User, SpotUserState>, serde_json::Error>` | foundation (rust-core) |
| 0x1d98190 | 246 | 228 | drop of `Result<SetUsdcEvmContract, serde_json::Error>` | foundation (rust-core) |
| 0x1da5530 | 172 | 133 | drop of `Result<(Question, QuestionSpec), serde_json::Error>` | foundation (rust-core) |

For the first 8 targets (table above), every byte outside the recorded relocation fields is equal, 27,683 bytes in 8
complete unwind ranges. The relocation fields are not filled in: the count of
raw-equal bytes is what the unlinked object happens to share with the target.

* The readers are instances for `serde_json::de::StrRead`.
* The variant order of `SetUsdcEvmContract` is read from the name table in
  `.data.rel.ro` (`l`, `L`, `i`, `d`, `b`, `o`); the earlier library had
  `d`, `b`, `l`, `L`, `i`, `o`. The struct variant reader and the drop match
  only with the table order.
* Where the target calls the out-of-line `btree::map::IntoIter::dying_next`
  from a map drop, the harness also drops a map of that key and value type by
  value (`walk` / `walk_set` in `exercise_all`).
* Negative control (in `offline.log`): with the earlier variant order and
  without those seven by-value uses, the build matches only 0x1ee7330,
  0x1da1fe0 and 0x1da5530. The two changes were tested together, not one at a
  time.

## Inferences and limits

* Type and field names are the serde names in #115. The Rust paths, and the
  payload types named in the drop labels, are the harness's own. Other types of
  the same layout give the same drop code.
* Call targets are checked to be function starts, constants by content and
  jump tables by arm. Which function each call reaches is not checked.
* 2026-12-17 (#3906): the target list now holds the unregistered functions the
  same build reproduces, 28 windows and 53,650 bytes (49,451 raw-equal), the 8
  above included. Harness and lock file are unchanged; `offline.log` lists every
  window. The 20 added windows (25,967 bytes): readers oracle_hip3::OraclePx 0x1eb9d50 (assets), ValueState<_, _, _> 0x1eed360 (foundation), spot_evm::SendToEvmData 0x1f33910 (bridge), CValidatorStakes 0x1f97ac0 (staking), trackers::VaultRelationship 0x2863220 (vaults), trackers::VaultRelationship 0x4443c50 (vaults); and
  14 drop glue bodies (rust-core).
  Many drops reuse one compiled body for several #115 addresses: drop glue is
  emitted in every codegen unit that needs it, and other types of the same
  layout give the same code, so the harness type in a drop label is a stand-in.
  Relocation fields are not filled in. Left out (see `offline.log`): extents
  other packets registered first, and the two 199-byte `VaultRelationship` seeds.
* 2026-12-17, second change (#3906): three source facts read from #115 are
  added to `harness/l/src/lib.rs`. (1) `HashSignatureTracker.qrs` takes the
  serde alias `quorum_l1_hashes`: its field visitor 0x2747510 maps both
  names to field 1. (2) A JSON reader of `ValueState<Validator, CValidator,
  Signature>`: 0x1f74a20 has the shape of the matched 0x1eaa1c0 with 104- and
  96-byte rows, which is `(Validator, Signature)` and `(CValidator, Signature)`.
  (3) By-value walks of `BTreeMap<Validator, Signature>` and
  `BTreeMap<CValidator, Signature>`, because 0x1f74a20 calls
  `IntoIter::dying_next` out of line (same rule as above). The new build
  reproduces every earlier target and 21 more windows (13,492 bytes): readers
  0x1f74a20 and 0x1f45980 (`ValueState<Validator, CValidator | NoVoter,
  Signature>`, foundation) and 19 drop glue bodies of `ValueState` and
  `HashHardQuorum` layouts (rust-core). Packet total: 49 windows, 67,142
  bytes, 61,845 raw-equal. The `HashSignatureTracker` readers (0x1ef3000,
  0x1f8c2f0, 9,838 bytes) are not matched by this build (see the fifth change).
* 2026-12-18, third change (#3906, foundation-p03): `book::OpenOrderTracker`
  loses its serde rename `u` / alias `user_to_data`. The #115 JSON reader
  0x1ee9dc0 (called twice from the `UserStates` reader 0x1e6eae0) compares
  the field name only with the 12-byte `user_to_data` and reports
  `missing_field("user_to_data")`; the old harness reader (3,075 bytes)
  also accepted `u`. The msgpack reader 0x1a90990 (another packet) does
  accept both names, so #115 has two types of this name; this harness models
  the JSON one. The new build reproduces every earlier target and 0x1ee9dc0
  (3,044 bytes, orderbook). Packet total: 50 windows, 70,186 bytes, 64,598
  raw-equal (see `offline.log`). The `UserStates` reader 0x1e6eae0 is not
  matched (similarity 0.32).
* 2026-12-22, fourth change (#3906, foundation-p03): `unsigned_qty!(WeiPriv,
  Wei)` is declared in `exch.rs` next to `Share` (lib.rs re-exports it);
  nothing else changes. The new build reproduces every earlier target and the #115
  JSON reader of `UserTokenLegState` (fields `b`/`basis` and `s`/`share`)
  0x1f56fa0 (1,857 bytes, 1,684 raw-equal, assets), which deserialize_tuple
  0x1e409f0 calls twice. Packet total: 51 windows, 72,043 bytes, 66,282
  raw-equal (see `offline.log`, two clean builds). Why the move changes the
  reader (codegen-unit split) is an inference, not measured.
* 2026-12-22, fifth change (#3906, foundation-p03): `exercise_all` also
  walks a `BTreeMap<u64, HeightTime>` by value (the rule above: in #115
  `drop_in_place::<HashSignatureTracker<_>>` 0x1d98f40 and both readers call
  the out-of-line `IntoIter::dying_next` 0x2447f90 for the `htm` map).
  Without it the harness inlines `dying_next` into an 845-byte
  `BTreeMap::drop`, and the readers are 9,528 bytes (similarity 0.868). The
  new build reproduces every earlier target and the two #115 JSON readers of
  `HashSignatureTracker<_>` 0x1ef3000 and 0x1f8c2f0 (9,838 bytes each, 9,263
  and 9,262 raw-equal, abci). #115 calls them from the 77 KB JSON reader
  0x1d7f620 (it holds the field names of `Locus`) and from
  `SeqAccess::next_element` 0x1d72fd0 and 0x1d700e0. Which one is the
  `L1Hash` and which the `AbciDigest` instance is not established (the
  harness bodies are equal outside relocations). The 383-byte drop 0x1d98f40
  also matches this build but is already registered (exact-copy packet) and
  is not registered again here. Packet total: 53 windows, 91,719 bytes,
  84,807 raw-equal (see `offline.log`, two clean builds).
* Near misses (for example `Level` 6,281 against 6,283
  bytes, and `AbstractionCounters` with two stack slots swapped) are not
  registered.

## Replay (Linux x86-64 host)

```sh
P=research/work-items/RE-001-node115-state-json-readers
python3 $P/replay.py --build work/state-json
python3 $P/replay.py --verify --rebuild work/state-json
python3 -m unittest tests.test_alt_state_decoders_115.StateJsonReaders
```

`offline.log` holds the compiler version, two clean builds and the comparison.
