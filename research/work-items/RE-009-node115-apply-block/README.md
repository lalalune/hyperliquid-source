# RE-009 node #115: application of one block (0x5a04e40)

- Component: abci. Issue: #3923. The function holds panic locations of `l1/src/abci/engine.rs` lines 168 to 431.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for all names and types.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** `0x5a04e40`..`0x5a065f8` (6,072 bytes) equals the function that rustc 1.95.0 emits for the harness in this packet: equal length, no
differing byte outside the 110 relocation fields, equal unwind program and exception table (208 bytes). Every field is bound to an address; the stored
body keeps its empty fields. The earlier Rust for this function
([RE-009-i3923-apply-block-pair-115](../RE-009-i3923-apply-block-pair-115/README.md)) compiled to 6,470 bytes.

## What the function does

1. Copy round, parent round, hardfork and time of the block. Check that the state is not frozen, that the round is above its parent, that round and
   hardfork continue the state, that there is one set of signers per batch, and one feature byte of the exchange (`+0xb9a`, value 3).
2. Unless an old block is replayed, enter the block scope of the thread. Begin the block, run the batches, and pair the results with the batch hashes in
   an ordered map. End the block and leave the scope.
3. On replay, advance the shared height and compare it with the state. Otherwise raise the two heights up to which a quorum was seen, log the new digest
   quorums and append each to the record file. Then compare every quorum digest with the own digest of that height. A difference saves the state and
   the checkpoint and panics. Drop the history up to both heights.
4. Commit. Return receipts, replies, the end result, the saved state and whether the freeze height changed.

## What the code shows about the source (inference)

- Steps 3 and the commit call are one closure that is called on the spot, or an equivalent inner function. Without it the temporaries of the checks get
  other stack slots.
- The two inputs are taken apart after the start time was read, and the slot of the copied block time exists before that.
- `into_iter` of the ordered map tests the tree storage first.
- The path to the mismatch report starts with a call that the compiler knows to be cold. The harness has an empty `#[cold]` function there.
- The time is recorded only by the larger layout; here the start time is read and not used again.

## Operands

Library locations, texts and format strings are compared by content. For the nine first-party locations the record keeps both sides, because the harness
has its own lines. Callees marked "different body" are stand-ins with only the signature modeled, and are tied to the node by their place in this
function. That includes begin, run, end and commit. The addresses in `cases.json` were read from #115 and reviewed against the registered names; they
are not predicted by the harness.

<!-- referents -->
| Compiled symbol | #115 address | Compiled body |
| --- | --- | --- |
| `_RINvNtCsgEmfK2I1SDS_4core9panicking13assert_failedjjEB4_` | `0x167bbb6` | equal body |
| `_RINvNtCsgEmfK2I1SDS_4core9panicking13assert_failedyyEB4_` | `0x167bbeb` | equal body |
| `_RNvMNtNtNtNtCsjrHSEGnQ3l9_3std3sys3pal4unix4timeNtB2_8Timespec3now.llvm.3643936799275306673` | `0x5c842e0` | equal body |
| `_RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call` | `0x5c87d50` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking5panic` | `0x1680e60` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt` | `0x1680e80` | equal body |
| `_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error` | `0x141e264` | equal body |
| `_RNvNtNtCsjrHSEGnQ3l9_3std2io5stdio6__print` | `0x5c9b830` | equal body |
| `_RNvXsd_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impyNtB9_7Display3fmt` | `0x1689420` | equal body |
| `_Unwind_Resume` | `0x63f0a50` | static or table |
| `_ZN10apply_base10BUILD_MODE` | `0x64f01c0` | static or table |
| `_ZN10apply_base16Records<T>4push` | `0x4e3a020` | different body: 300 bytes built, 477 in the node |
| `_ZN10apply_base3log7PROGRAM` | `0x64f0190` | static or table |
| `_ZN10apply_base6l1_map18L1Map<K, V>6insert` | `0x4dd0010` | different body: 1301 bytes built, 1289 in the node |
| `_ZN10apply_base6l1_map18L1Map<K, V>9split_off` | `0x4de4a60` | different body: 1380 bytes built, 1594 in the node |
| `_ZN10apply_base6l1_map18L1Map<K, V>9split_off` | `0x4de5ad0` | different body: 1380 bytes built, 1390 in the node |
| `_ZN10apply_base8blocking18run_maybe_blocking` | `0x4e4a740` | different body: 545 bytes built, 538 in the node |
| `_ZN10apply_base9zip_equal9zip_equal` | `0x4e44ef0` | equal body |
| `_ZN44_<&T as core::fmt::Display>3fmt` | `0x5b08940` | different body: 9 bytes built, 253 in the node |
| `_ZN44_<&T as core::fmt::Display>3fmt` | `0x5616320` | equal body |
| `_ZN44_<&T as core::fmt::Display>3fmt` | `0x5616370` | equal body |
| `_ZN4core3ops8function6FnOnce9call_once` | `0x150bfd0` | different body: 22 bytes built, 17 in the node |
| `_ZN4core3ptr106drop_in_place<alloc::vec::Vec<(&apply_l1::engine::Batch, apply_l1::engine::Signed)>>` | `0x5a45f90` | different body: 86 bytes built, 172 in the node |
| `_ZN4core3ptr126drop_in_place<alloc::vec::Vec<([u8; 32], alloc::vec::Vec<apply_l1::reply::Outcome>)>>` | `0x5a44930` | equal body |
| `_ZN4core3ptr144drop_in_place<apply_base::l1_map::L1Map<usize, ([u8; 32], alloc::vec::Vec<apply_l1::reply::Outcome>)>>` | `0x5a45790` | equal body |
| `_ZN4core3ptr44drop_in_place<apply_l1::engine::Ended>` | `0x5a4df00` | different body: 493 bytes built, 541 in the node |
| `_ZN4core3ptr45drop_in_place<apply_l1::engine::Signed>` | `0x5a3dd20` | different body: 172 bytes built, 226 in the node |
| `_ZN4core3ptr45drop_in_place<apply_l1::reply::Outcome>` | `0x5b232a0` | equal body |
| `_ZN4core3ptr68drop_in_place<alloc::vec::Vec<apply_l1::engine::Signed>>` | `0x5a42240` | different body: 94 bytes built, 192 in the node |
| `_ZN4core3ptr69drop_in_place<alloc::vec::Vec<apply_l1::engine::Receipt>>` | `0x5a4eda0` | different body: 194 bytes built, 241 in the node |
| `_ZN4core3ptr83drop_in_place<(&apply_l1::engine::Batch, apply_l1::engine::Signed)>` | `0x5a45510` | different body: 173 bytes built, 226 in the node |
| `_ZN4core9panicking13assert_failed` | `0x5a5d41d` | equal body |
| `_ZN4core9panicking13assert_failed` | `0x5a5d384` | equal body |
| `_ZN5alloc11collections5btree3map25IntoIter<K, V, A>10dying_next` | `0x51e06d0` | different body: 958 bytes built, 938 in the node |
| `_ZN5alloc11collections5btree3map25IntoIter<K, V, A>10dying_next` | `0x51e06d0` | different body: 958 bytes built, 938 in the node |
| `_ZN5alloc11collections9vec_deque21VecDeque<T, A>16binary_search_by` | `0x57f8bb0` | equal body |
| `_ZN5alloc7raw_vec19RawVec<T, A>8grow_one` | `0x59624d0` | equal body |
| `_ZN5alloc7raw_vec19RawVec<T, A>8grow_one` | `0x5962770` | equal body |
| `_ZN63_<apply_l1::engine::Digest as core::fmt::Display>3fmt` | `0x5aaa250` | different body: 6 bytes built, 293 in the node |
| `_ZN6chrono6offset3utc3Utc3now` | `0x1629690` | equal body |
| `_ZN77_<apply_base::log::LimitedDisplay<T> as core::fmt::Debug>3fmt` | `0x5829ca0` | equal body |
| `_ZN78_<apply_base::depth::scope::BlockScope as core::ops::drop::Drop>4drop` | `0x150d9b0` | different body: 37 bytes built, 24 in the node |
| `_ZN79_<apply_base::log::LimitedDisplay<T> as core::fmt::Display>3fmt` | `0x582a220` | equal body |
| `_ZN86_<alloc::vec::into_iter::IntoIter<T, A> as core::ops::drop::Drop>4drop` | `0x59ce450` | different body: 410 bytes built, 436 in the node |
| `_ZN86_<alloc::vec::into_iter::IntoIter<T, A> as core::ops::drop::Drop>4drop` | `0x59d35b0` | equal body |
| `_ZN89_<chrono::format::formatting::DelayedFormat<I> as core::fmt::Display>3fmt` | `0x4ee55d0` | equal body |
| `_ZN8apply_l16engine10commit_any` | `0x5a07ec0` | different body: 6 bytes built, 2140 in the node |
| `_ZN8apply_l16engine7end_any` | `0x54897e0` | different body: 6 bytes built, 12544 in the node |
| `_ZN8apply_l16engine7run_any` | `0x5486610` | different body: 6 bytes built, 263 in the node |
| `_ZN8apply_l16engine9begin_any` | `0x5483850` | different body: 6 bytes built, 1779 in the node |
| `_ZN98_<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T, I>>9from_iter` | `0x5b785d0` | equal body |
| `_rjem_malloc` | `0x6355830` | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | not compiled by this harness |
<!-- end -->

## Harness and build devices

`base` holds the shared parts (ordered map, log line, depth scope), `l1` the engine, `bin` the driver with the jemalloc symbols. Things that are chosen
so that rustc makes the decisions of the node, and are no claim about it:

- `reach` in `engine.rs`: more than sixteen generic instances behind the begin call. rustc then gives up its call cycle search and inlines nothing of this
  crate before LLVM. The real begin function reaches far more code.
- `repeated!` in `base` makes the bodies of the record writer and of the blocking dispatch too large to be inlined.
- `Body` in `engine.rs` stands in for the action enum. Its variants are invented; only a large drop function that may unwind is needed.
- `begin_any`, `run_any`, `end_any`, `save_any` and `commit_any` are marked `inline(never)`.
- Two callers per layout in `lib.rs` keep the function out of line.

Flags: the release profile (`opt-level=3`, ThinLTO, overflow checks, 16 codegen units). The harness also compiles the layout with part times, `0x5a06600`.
That one is not equal (6,310 of 6,326 bytes) and is not claimed.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-apply-block/verify.py --rebuild --controls
```

`verify.py` alone replays the stored body. [offline.log](offline.log) is the output of the command above. The verifier is that of
[RE-007-node115-child-netting-entry](../RE-007-node115-child-netting-entry/README.md), unchanged.
