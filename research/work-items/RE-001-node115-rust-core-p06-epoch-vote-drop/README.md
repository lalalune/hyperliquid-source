# RE-001 node #115: drop glue of the epoch-vote record, five copies of rust-core part 6 (#11390)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; neither the node nor the harness binary is executed.

## Result

`core::ptr::drop_in_place::<EpochVote>` of the vendored-p05 JSON harness (rustc 1.95.0, default features, 16 codegen units,
thin LTO) is 520 bytes and equals five complete `.eh_frame` functions of #115 outside its relocation fields:
0x34ad600, 0x3d0ffe0, 0x3d5a1f0, 0x3d92d40 and 0x4534e00. 5 new windows, 2,600 bytes, 2,351 raw-equal. Two builds give
equal objects; `census.py --verify --rebuild` finds the body again in the second build (offline.log).

The harness record, as in `harness/l/src/lib.rs`:

    pub struct EpochVote { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: Standing }
    pub struct VoteTrackerInner<P, K, V, A, B, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
    pub struct Standing { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }

## What is and is not shown

* Observed (#115 body): a `String` at 0, an L1Map at 0x18 whose ring rows are 40 bytes and are dropped by
  0x45305c0 (already registered as the slice drop of `((), UniqueKeyState<(), CValidator, CValidator, ()>)` rows) and whose
  tree arm calls `IntoIter::drop` 0x3940590, 16 bytes at 0x38 that are never read (the `HardQuorum` pair of `f64`), and an
  L1Map at 0x48 with 32-byte Copy rows whose tree arm is an inlined `dying_next` loop (0x3905690). That is the field order
  name, vote rows, policy, validator standing of the harness record.
* owners.tsv.gz lists 0x3d0ffe0 as the first slot of a vtable (one 8-byte reference, file offset 0xa36f0) and the other
  four as copies with the same code and destinations.
* Inference: these are drops of one epoch-vote record type (validator votes with a quorum policy and a stake standing).
  The harness names come from the vendored-p05 reconstruction; the node type name is not proven. The windows are tagged
  `foundation` / `rust-core` (compiler drop glue), not first-party credit.
* Build device: the harness instantiates the glue out of line only after one added line takes its address
  (`std::ptr::drop_in_place::<EpochVote> as unsafe fn(_)` after `use_it::<EpochVote>(b)` in `each`). Otherwise `harness/` is
  the unchanged copy of `RE-001-node115-foundation-p07-cgu4-slice-drops/harness` (the diff is in offline.log).

## Reproduction

```sh
bash research/work-items/RE-001-node115-rust-core-p06-epoch-vote-drop/build.sh OUT
python3 research/work-items/RE-001-node115-rust-core-p06-epoch-vote-drop/census.py --verify --rebuild OUT/release/deps
python3 tools/run_tests.py --only tests/test_rust_core_p06_epoch_vote_drop_115.py
```
