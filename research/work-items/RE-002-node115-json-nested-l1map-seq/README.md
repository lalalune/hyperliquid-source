RE-002 · serde_json pretty sequence writers over L1Map and SeqMap pairs
=======================================================================

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
Issue #11389 (vendored crates, part p09). Component allocation: foundation. Dependency: `vendored-crates`
(serde_json 1.0.154, serde 1.0.229). Static analysis only: the captured node is read, never executed.
Status: partial. No gate is claimed.

| Metric | Value |
| --- | ---: |
| Target FDEs examined (`targets.json`) | 12 |
| Windows registered here | 11 (23,036 bytes) |
| Equal outside relocation fields | 21,844 of 21,844 bytes |
| Raw-equal bytes, relocation fields included | 21,965 |
| Distinct compiled bodies | 5 |
| Relocation fields, each bound (table below) | 298 |
| Rejected | 1 (0x2524320) |

The windows are in `research/byte-windows/dep-json-nested-l1map-seq.json`. All numbers are in `offline.log`.

Question
--------

Which source gives the 2,110-byte `Serializer::collect_seq` functions of shapes 213a331c00 (0x25217f0, 0x2529130,
0x500ba90, 0x5055050) and c1fc52804c (0x2524320, 0x50013d0), the 2,825-byte ones of shape 09ed75082e
(0x25303e0, 0x500af80), and the SeqMap writers of shapes 29ab49d669 (0x2522930, 0x5010cf0; 1,685 bytes) and 7e2175426f
(0x2541930, 0x503a750; 1,733 bytes)?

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
| memcpy GOT slot | GLOB_DAT relocation for `memcpy` | 27 |
| overflow panic GOT slot | RELATIVE value is the add or sub overflow panic | 22 |
| zmij GOT slot (0x64e13d0) | RELATIVE value is the registered `write_to_zmij_buffer` window 0x5d0e4c0, and that FDE equals the compiled 945-byte callee | 2 |
| panic `Location` | same line and column in serde_json `src/ser.rs` | 22 |
| RawVec grow, string writers, itoa and the inner `collect_seq` | target callee FDE equals the compiled callee outside that callee's relocation fields | 207 |
| hex `serialize_raw`, B-tree `Iter::next` | callee is a registered window of that function; for `next` the node `len`/`parent_idx` offsets are equal | 18 |

| Window | Inner `collect_seq` callee (equal to compiled) | Compiled body | Replaces copy entry |
| --- | --- | --- | --- |
| 0x25217f0 | 0x256d980 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-25217f0 |
| 0x2529130 | 0x254b440 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-2529130 |
| 0x500ba90 | 0x50099e0 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-500ba90 |
| 0x5055050 | 0x504b7b0 | `Iter<User, L1Map<TwapId, TwapState<M>>>` | node115-dcopy-5055050 |
| 0x50013d0 | 0x50302c0 | `Iter<User, L1Map<Token, Wei>>` | node115-xcopy-50013d0 |
| 0x25303e0 | none (elements written inline) | `Iter<Perp, Vec<f64>>` | none (not registered before) |
| 0x500af80 | none (elements written inline) | `Iter<Perp, Vec<f64>>` | none (not registered before) |
| 0x2522930 | none | `&IndexMap<Address, User>` (same bytes as `&IndexMap<User, User>`) | none (not registered before) |
| 0x5010cf0 | none | `&IndexMap<Address, User>` (same bytes as `&IndexMap<User, User>`) | none (not registered before) |
| 0x2541930 | none | `&IndexMap<Cloid, Oid>` | none (not registered before) |
| 0x503a750 | none | `&IndexMap<Cloid, Oid>` | none (not registered before) |

`TwapState<PerpMarket>` and `TwapState<SpotMarket>` compile to the same bytes; the record lists the second as an
equivalent body.

* Shape 09ed75082e (added in run 5 of p09) is the harness's `FundingTracker.asset_to_premiums:
  L1Map<Perp, Vec<f64>>` writer: each pair is `[asset, [f64, ...]]`, the u64 key through itoa and each float through
  zmij. With the harness as it is, the body is equal except one call: the build calls `zmij::write::<f64>` directly
  (`e8`, 5 bytes), the node calls `<f64 as zmij::private::Sealed>::write_to_zmij_buffer` through the GOT slot
  0x64e13d0 (`ff 15`, 6 bytes). The following code is one byte off until a padding nop absorbs it, so
  only 2,540 of 2,657 bytes outside relocation fields are equal (`compare.py --probe-default-zmij`, in `offline.log`). In the default zmij split, `write::<f64>` (945 bytes)
  and the 5-byte `write_to_zmij_buffer` jump land in different units, and ThinLTO inlines the jump into the
  caller. The node's registered `write_to_zmij_buffer` at 0x5d0e4c0 is itself 945 bytes, so there `write` was
  inlined into it. `compare.py` therefore adds `[profile.release.package.zmij] codegen-units = 1` to the copied
  harness. The compiled 945-byte `write_to_zmij_buffer` then equals 0x5d0e4c0 outside its relocation fields, and
  both 2,825-byte writers are equal at every byte outside relocation fields. Adding this profile entry leaves the
  five earlier bodies unchanged (same digests in `bodies.json`). The node's zmij unit count is inferred from this
  one function; other settings that keep `write` in the same unit would give the same bytes.
* Shapes 29ab49d669 and 7e2175426f (also run 5 of p09) are pretty `collect_seq` writers over the harness's
  `SeqMap` (an `IndexMap` newtype, buckets of 48 bytes for 20-byte keys and values). The node passes a pointer to the
  map and reads the entries `Vec` (`ptr` at +8, `len` at +0x10) inside the writer; the harness's
  `SeqMap::serialize` calls `s.collect_seq(self.0.iter())`, so its writers take a ready iterator by value and
  do not match. `compare.py` changes that one line in the copied `l/src/exch.rs` to
  `s.collect_seq(&self.0)`. The `&IndexMap<Address, User>`, `&IndexMap<User, User>` and `&IndexMap<Cloid, Oid>`
  writers are then equal to the four extents at every byte outside relocation fields, with every field bound. This
  edit leaves the seven L1Map bodies unchanged. It changes every other `SeqMap` writer in the build, so the
  harness itself is not edited: other packets compare its `.iter()` form.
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
python3 -B $p/compare.py --probe-default-zmij work/nested-z   # negative control: default zmij split
python3 -B $p/compare.py --match                 # rewrites windows.json; must be unchanged
python3 tools/run_tests.py --only tests/test_json_nested_l1map_seq_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

MIT licensed.
