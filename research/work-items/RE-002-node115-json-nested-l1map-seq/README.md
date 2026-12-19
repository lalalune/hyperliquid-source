RE-002 · serde_json pretty sequence writers over nested L1Map pairs
===================================================================

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Issue #11389 (vendored crates, part p09). Component allocation: foundation. Dependency: `vendored-crates`
(serde_json 1.0.154, serde 1.0.229). Static analysis only: the captured node is read, never executed.
Status: partial. No gate is claimed.

| Metric | Value |
| --- | ---: |
| Target FDEs examined (`targets.json`) | 6 |
| Windows registered here | 5 (10,550 bytes) |
| Equal outside relocation fields | 10,070 of 10,070 bytes |
| Raw-equal bytes, relocation fields included | 10,126 |
| Distinct compiled bodies | 2 |
| Relocation fields, each bound (table below) | 120 |
| Rejected | 1 (0x2524320) |

The windows are in `research/byte-windows/dep-json-nested-l1map-seq.json`. All numbers are in `offline.log`.

Question
--------

Which source gives the 2,110-byte `Serializer::collect_seq` functions of shapes 213a331c00 (0x25217f0, 0x2529130,
0x500ba90, 0x5055050) and c1fc52804c (0x2524320, 0x50013d0)?

Observations
------------

* Each function takes a nine-word L1Map iterator by pointer (tag 2 = deque of pairs, otherwise a B-tree iterator),
  writes each pair as a two-element pretty JSON array, writes the 20-byte key through the hex writer and passes the
  value, an inner L1Map at pair offset 0x18 (pair stride 0x38), to an out-of-line inner `collect_seq`. The B-tree
  `Iter::next` is called out of line (0x2385b20 in the 0x25 band, 0x51356d0 in the 0x50 band).
* The RE-002 trading-state encoder harness (`research/work-items/RE-002-node115-trading-state-encoders/harness`) has
  these nested maps: `TwapTracker.user_to_id_to_state: L1Map<User, L1Map<TwapId, TwapState<M>>>` and
  `FeeTracker.collected_builder_fees: L1Map<User, L1Map<Token, Wei>>`. Its binary crate, built as it is, inlines
  the B-tree `next` into these writers, unlike the node.
* `compare.py --build` copies that harness into the build directory and changes one line: the B-tree arm of the
  L1Map iterator calls an `#[inline(never)]` wrapper around `btree_map::Iter::next` (the same device as
  RE-008-staking-delegation-json `tree.rs`). It builds the binary crate `trading_state_encoders_one` with
  rustc 1.95.0, opt-level 3, overflow checks, thin LTO and 24 codegen units. Two builds from different directories
  give identical `bodies.bin` and `bodies.json` (`offline.log`).
* Every byte outside the relocation fields is equal for all six target FDEs. `compare.py --match` accepts a window
  only when every relocation field also binds:

| Field | Requirement | Count |
| --- | --- | ---: |
| memcpy GOT slot | GLOB_DAT relocation for `memcpy` | 5 |
| overflow panic GOT slot | RELATIVE value is the add or sub overflow panic | 10 |
| panic `Location` | same line and column in serde_json `src/ser.rs` | 10 |
| RawVec grow, string writers and the inner `collect_seq` | target callee FDE equals the compiled callee outside that callee's relocation fields | 85 |
| hex `serialize_raw`, B-tree `Iter::next` | callee is a registered window of that function; for `next` the node `len`/`parent_idx` offsets are equal | 10 |

| Window | Inner `collect_seq` callee (equal to compiled) | Compiled body | Replaces copy entry |
| --- | --- | --- | --- |
| 0x25217f0 | 0x256d980 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-25217f0 |
| 0x2529130 | 0x254b440 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-2529130 |
| 0x500ba90 | 0x50099e0 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-500ba90 |
| 0x5055050 | 0x504b7b0 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-5055050 |
| 0x50013d0 | 0x50302c0 | `Iter<User, L1Map<Token, Wei>>` | node115-xcopy-50013d0 |

`TwapState<PerpMarket>` and `TwapState<SpotMarket>` compile to the same bytes; the record lists the second as an
equivalent body.

* Rejected: 0x2524320 is equal outside relocations, but its inner callee 0x2565080 (1,984 bytes) is not equal to the
  compiled `collect_seq<Iter<Token, Wei>>`. Its inner map has 16-byte pairs of some other type. It keeps its
  existing `node115-dcopy-2524320` entry.

Inferences and limits
---------------------

* Before this packet the five extents were covered only by automatic copy entries that reuse the body of
  RE-001-node115-nested-map-pretty (source windows at 0x45fc070 and 0x45fc8b0). Here each extent has its own
  compiled body with every relocation field bound, so the copy entries are removed from
  `exact-copies.json` and `exact-copies-differing-callees.json` in the same commit (`replaces` in
  `windows.json`). The registered byte total does not change.
* Equal code and an equal inner writer show that the node's types have the same layout and serialization as the
  harness types. They do not prove the node's type names; other types with the same layout would compile the same.
* The `tree_next` wrapper is a build device that keeps `Iter::next` out of line as in the node. It is not a claim
  about the original source.

Replay
------

Run from the repository root (Linux x86-64, rustc 1.95.0, Python 3):

```sh
p=research/work-items/RE-002-node115-json-nested-l1map-seq
python3 -B $p/compare.py --check work/nested-d   # rebuild, must equal bodies.bin and bodies.json
python3 -B $p/compare.py --match                 # rewrites windows.json; must be unchanged
python3 tools/run_tests.py --only tests/test_json_nested_l1map_seq_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

MIT licensed.
