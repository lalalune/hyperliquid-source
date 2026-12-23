# RE-009 #3923: JSON readers of the hash signature trackers

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

Question: which record definitions and which other users of the same library code make
`#[derive(Deserialize)]` with the `serde_json` string reader produce the readers called by the two 9,838-byte
readers of `struct HashSignatureTracker with 6 elements`?

## Result

6 complete unwind ranges, 11,630 bytes, from 3 compiled bodies. Every byte outside the recorded
four-byte relocation fields is equal. No window is raw-equal: the fields are not filled in.

| Range | Bytes | Reader | Component | Callers |
| --- | ---: | --- | --- | --- |
| 0x1e68620..0x1e696f5, 0x1f89dd0..0x1f8aea5 | 4,309 each | `RawSignatureTracker` struct | foundation | 0x1ef3000 and 0x1f8c2f0, twice each |
| 0x289ae20..0x289b111, 0x3678c30..0x3678f21 | 753 each | `QuorumStatus` of a `DestinationAndUsd` | foundation | 0x1e71600, 0x404db80 |
| 0x289b1a0..0x289b491, 0x36784f0..0x36787e1 | 753 each | `QuorumStatus` of a `UserAndUsd` | foundation | 0x1f3f220, 0x40ead90 |

The two `HashSignatureTracker` readers 0x1ef3000 and 0x1f8c2f0 (callers 0x1d72fd0 / 0x1d700e0, 0x1d7f620) were found
here and, independently, in [RE-001-node115-state-json-readers](../RE-001-node115-state-json-readers/), which reached
main first and registers them. This packet does not register them again; the harness still compiles them.

The start addresses, calls and registered callee labels are listed by `replay.py --callees`
(in `offline.log`).

## Observations in #115

* 0x1ef3000 names its record with the relocated text at 0x6422448 and reads the fields `tracker`,
  `qrs`, `highest_quorum_height`, `htm`, `adu`, `h`. It calls 0x1e68620 for `tracker`.
* 0x1e68620 names `struct RawSignatureTracker with 3 elements` (0x6422998). It frees its map through
  `IntoIter::drop` (0x2483f20) with the iterator built in place, so `BTreeMap::drop` is inlined there.
* 0x289ae20 passes the 17-byte name `DestinationAndUsd` and two field names starting with
  `destination` to its struct reader 0x1f92800; 0x289b1a0 passes the 10-byte `UserAndUsd` and `user`
  to 0x1ee94c0.
* 0x1d6d330, the key reader called by the two `HashHardQuorum` readers, accepts `h` or `l1_hash`, `a` or
  `hot_user_to_signature`, `b` or `hard_voter_to_signature`.

## Rebuild

`harness.py` stages the harness of [RE-001-node115-state-json-readers](../RE-001-node115-state-json-readers/)
(independently written types, vendored crates) and applies four edits: the three aliases above, the two named
vote values, one never-inlined function that turns a map into a list of rows, and by-value uses of the
tracker's map (the base harness has the one of the `htm` map). The last two are build devices: the node must have some second user of
that iterator, but nothing here shows which one.

Build: rustc 1.95.0, `cargo build --release --offline --locked`, ThinLTO, 16 codegen units, overflow checks,
prefixed jemalloc. Only post-ThinLTO objects are read. 4 and 8 units gave the same matches.

## Controls

* Base harness, as it was before it held the `htm` use: `RawSignatureTracker` is 4,211 bytes, no match.
* Feature `second` leaves out the list of rows: both `RawSignatureTracker` ranges are lost, the other four stay.
* `QuorumStatus` with the base harness's vote value `UserUsd` differs in one byte, the name length.
* `replay.py --verify` flips one unmasked byte per window and requires a rejection. The unit test also
  moves each extent by one byte in both directions.

## Limits

* `AbciDigest` and `L1Hash` give identical code, so which copy reads which hash is unknown.
  `VoteTrackerInner` is the harness's Rust name; the node's serde name is `RawSignatureTracker`.
* Jump tables, constants and function starts behind the masked fields are checked. Callee identity is
  only listed, by the labels other packets registered.
* `HashHardQuorum` itself (0x1e452a0, 0x1f6eaf0, 5,186 bytes) is not matched: with the aliases the harness gives
  5,288 bytes. The target keeps the drop of an earlier `a` value in the loop; the harness removes it.

## Replay

```sh
P=research/work-items/RE-009-node115-abci-tracker-json
python3 $P/replay.py --build work/tracker-json
python3 $P/replay.py --verify --rebuild work/tracker-json
python3 $P/replay.py --control work/tracker-json
python3 $P/replay.py --callees
python3 tools/run_tests.py --only tests/test_abci_tracker_json_115.py
```
