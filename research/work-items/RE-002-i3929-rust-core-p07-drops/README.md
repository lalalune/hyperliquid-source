RE-002 / issue 11390 · node 115 · compiler drop glue matched with layout-equivalent stand-in types (rust-core-p07)
==================================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. [offline.log](offline.log) holds the raw
commands and outputs behind every number here. Worker: rust-core-p07 (part list rust-core-p07).

Result
------

| #115 FDEs | Bytes | Raw-equal | Compiled body | Relocations |
| --- | ---: | ---: | --- | --- |
| 0x4f31440, 0x562c570, 0x5a47a80 | 3 x 366 = 1,098 | 1,028 | `drop_in_place::<JobResult<(Option<E>, Option<E>)>>` (stand-in E) | 7 per window, all resolve equal |
| 0x4f2e3b0, 0x51b4b00, 0x5b0fee0 | 3 x 225 = 675 | 602 | `drop_in_place::<Vec<Row>>`, 0xf8-byte stand-in Row | 7 per window: 5 equal, 1 unverified (`panic_in_cleanup`, undefined in the object), 1 declared stand-in callee |
| 0x4f2fa10, 0x51b7f50, 0x5b13e50 | 3 x 226 = 678 | 605 | `drop_in_place::<Vec<Row>>`, 0x198-byte stand-in Row | 7 per window: 5 equal, 1 unverified (`panic_in_cleanup`), 1 declared stand-in callee |
| 0x452c1b0, 0x452c260 | 2 x 176 = 352 | 286 | `drop_in_place::<S>`, stand-in L1Map row (built at codegen-units 4) | 9 per window: 5 equal, 1 unverified (`panic_in_cleanup`), 3 declared stand-in callees (field, VecDeque and BTreeMap drops) |
| 0x4df7d90, 0x4f33ea0 | 2 x 465 = 930 | 864 | `drop_in_place::<S>`, stand-in struct of an L1Map and three BTree maps/sets | 10 per window: 4 equal, 1 unverified (`panic_in_cleanup`), 5 declared stand-in callees (`dying_next`, BTreeMap drop) |
| 0x46dc8b0 | 199 | 165 | `<&UsdcNtli as Debug>::fmt`, first-party (component assets) | 9: 6 equal, 3 unverified |
| 0x43565a0 | 34 | 32 | `drop_in_place::<E>`, stand-in enum { variant dropped out of line, Bytes-layout value } | 1: the declared stand-in callee |
| 0x44df440 | 81 | 69 | `drop_in_place::<Option<S>>`, stand-in S with two out-of-line field drops | 5: 1 equal, 1 unverified, 3 to declared stand-in callees |
| 0x45339a0 | 180 | 160 | drop of the `DropGuard` of `LinkedList<Vec<X>>::drop`, X = `([u8; 20], Map<u64, u64>)` (dependency rust-alloc) | 5: 4 equal, 1 to the declared stand-in callee |
| 0x4f38ef0 | 293 | 251 | `driftsort_main` for 0xf8-byte elements that need drop, stand-in element (built at codegen-units 8) | 11: 6 equal, 3 unverified, 2 to declared stand-in callees (`drift::sort`, `Vec` `Drop::drop`) |
| 0x435a270, 0x43672a0, 0x438af30, 0x4363500 | 531 + 858 + 2,084 + 377 = 3,850 | 3,754 | stable `slice::sort` helpers `median3_rec`, `sort4_stable`, `small_sort_general_with_scratch`, `insert_tail` for 48-byte elements with a derived `Ord` (drops_sort48.rs; component assets, dependency rust-core) | 24: 23 equal (memcmp, memcpy, `_Unwind_Resume`, the sibling helpers), 1 unverified (`panic_on_ord_violation`) |
| 0x474de20 | 277 | 253 | `drop_in_place::<log4rs::encode::pattern::FormattedChunk>`, the real log4rs 1.3.0 type (not a stand-in), compiled in cargo package l4/ | jump-table base, 4 calls to `drop_in_place::<[Chunk]>` (#115 0x474df40), 3 `_rjem_sdallocx` GOT slots, `_Unwind_Resume` |
| 0x50f9f80, 0x50faf90 | 2 x 324 = 648 | 596 | `core::iter::try_process` for `collect::<Result<L1Map<K, V>, Error>>()` with 16-byte rows (collect324.rs; components action-wire, the callers) | 7 per window: 2 equal (`_rjem_sdallocx` GOT, `_Unwind_Resume`), 1 unverified (`panic_in_cleanup`), 4 to declared stand-in callees (Vec collect, Vec -> L1Map builder, tree drop, error drop) |
| 0x561f440 | 289 | 275 | `<&mut F as FnMut>::call_mut`, the for_each closure of `VecDeque::clone` for 40-byte rows `(u64, Option<S>)`, S { u64, Vec<24-byte Clone element> } (collect324.rs, stand-in types; caller the fold 0x4fd0ee0) | GOT loads (`_rjem_malloc`, allocation-error handler, add-overflow panic) and the enumerate.rs:141:17 panic Location, all resolve equal or unverified |

Each window equals one rustc 1.95.0 body outside its 4-byte relocation fields. For the JobResult drops
`tools/relmatch.py` resolves all 7 fields equal (GOT loads of `_rjem_sdallocx` and the `_Unwind_Resume` call).
For the Vec drops, the call to the 0xb0-byte field drop goes to a declared stand-in (select.json
`stand_in_callees`): its compiled body is 14 B against 360 B at the #115 destination 0x5b1f1c0, so the callee is
checked only to start a complete FDE. That destination is registered elsewhere as a copy of the node-runtime
rolling record Writer drop (node115-fp-rejection-task-5b1f1c0).


try_process of an L1Map collect (0x50f9f80, 0x50faf90)
-------------------------------------------------------

- Observed in #115: both copies build a GenericShunt of a 0x50-byte iterator and a residual pointer whose
  "no error" value is the 16-bit tag 0x1a2; they call a Vec collect (0x5b9f8a0, 0x5b9e440), then pass the Vec to an
  out-of-line builder 0x4dbfbb0 (439 B; small-sort, then deque or tree) that returns the 0x20-byte map. On an error the
  partial map is dropped: niche value 0x8000000000000000 in the first word calls the tree drop 0x524d1a0, otherwise one
  `_rjem_sdallocx` of cap * 16 with flags 0. The error drop on unwind is 0x50f0280 (registered as the shared Error drop).
- Inference: the result type is `Result<L1Map<K, V>, Error>` with 16-byte (K, V) rows and the 112-byte, 16-aligned
  Error of RE-010-node115-selection-collectors (stand-in reused unchanged), and `L1Map::from_iter` is
  "collect a Vec, then call a non-inlined builder". The iterator and row types are stand-ins of the same sizes; the
  callers 0x53c3901 / 0x53c3cd1 sit in action-wire code (callers.py).
- Unknown: the real iterator, K and V, and the builder source. The callees are stand-in bodies (sizes in offline.log).

VecDeque clone closure (0x561f440)
----------------------------------

- Observed in #115: the closure writes a 40-byte row at buffer + (head + i) * 0x28, increments the written count and
  then i with an overflow check whose Location is /rustc/59807616e1fa.../library/core/src/iter/adapters/enumerate.rs:141:17.
  The row is a u64, then a value whose first word is a Vec capacity with the None niche 0x8000000000000000; the Some
  payload is a Vec of 24-byte elements copied one by one with a pointer bump, and one more u64 read before the copy.
- Inference: stand-in (u64, Option<S>), S { n: u64, v: Vec<W> }, W(u64, Option<u64>). Variants tried while
  developing and not reproduced in offline.log, so stated without numbers: [u64; 3] elements give an indexed copy loop,
  Option<(Vec<W>, u64)> reads the u64 after the copy, and Option<(u64, Vec<W>)> puts the u64 first in memory; none of
  them equals the node. The real row types are unknown.
- Build: collect324.rs needs --remap-path-prefix for the rust-src sysroot (build.sh), otherwise the Location names
  the local rustlib path (125-byte file name against 91) and pack.py rejects the window.

Observations
------------

- Each #115 copy reads a tag byte at 0x0. Tag 0x2f returns, tags 0x31 and above drop a boxed trait object at
  0x8/0x10 through its vtable (drop slot null-checked, then `_rjem_sdallocx` with the vtable size and alignment
  flags), and the dataful case drops two 0x48-byte fields at 0x0 and 0x48. Each field is skipped on tag 0x2e; tag
  0x10 frees byte buffers at +0x8 and +0x20, tags 0x13 and 0x20 free one at +0x8.
- Direct callers (`callers.py`, in offline.log): 0x4f31440 is called from three `std::thread::LocalKey::with`
  instances, 0x562c570 from six rayon_core `StackJob::execute` instances, 0x5a47a80 from three
  `Registry::in_worker_cross` instances (labels of their registered windows).

- The three Vec drops have the same callees: 0x5b1f1c0 for the field at +0x20 and 0x5b0b5c0 (41 B,
  registered as an FDE twin) for the element drop on the unwind path. Their callers are a `driftsort_main` (0x4f37900)
  and Vec `from_iter` functions, one of them registered as `from_iter` over a VecDeque IntoIter of 248-byte L1Map rows.

- 0x4f2fa10 and its copies drop a buffer of 32-byte elements at +0x20 and call 0x5b1fc50 (registered as an exact
  copy of a 443 B drop) for the field at +0x38; the unwind path calls 0x5b102a0 for the remaining elements.
- 0x452c1b0 and 0x452c260 first call a BTreeMap drop (0x392f8e0) for the field at +0x58, free a Vec<u64> at +0x18,
  then test the word at +0x38 for the niche value 0x8000000000000000: if set they tail-call a BTreeMap drop
  (0x39337c0) for +0x40, otherwise they call `VecDeque::drop` (0x458bc60) and free its 0xe0-byte-row buffer. Only the
  first call has a landing pad (free the Vec, call the L1Map drop 0x452e0f0 or 0x452e140, resume). They differ only in
  that cleanup callee. Callers are L1Map row drops (0x458e360, 0x4591100) and two registered differing-callee copies.

- 0x4df7d90 and 0x4f33ea0 test the word at +0x0 for the niche 0x8000000000000000: if set they walk a BTreeMap at
  +0x8 with `dying_next` 0x51ded00 (938 B), otherwise they free a ring buffer of 24-byte rows. They then walk BTree
  maps at +0x20 and +0x38 with `dying_next` 0x51dc470 and tail-call a BTreeMap drop (0x5247710, 845 B) for +0x50; the
  cleanup path calls 0x5242510 for the two maps. Callers: 0x4df7d90 from node-runtime (0x4d56d10) and consensus
  (0x4dfe6d0) functions, 0x4f33ea0 from a foundation lock scope (0x4f1cfb0) and `profiled_rw_lock::compute_write` closures (0x4fca680).

- 0x46dc8b0 writes `"UsdcNtli"` (0x4590a8, 8 bytes) and the i64 (`core::fmt::write` with the i64 `Display` at 0x1689590),
  then `", "` and the static `&str` at 0x6493628 (`"Perp"`), then `")"`. It has no direct caller (reached through a vtable).
  0x46dcc40 (`"Ntli"`, i64) and 0x46dcd10 (`"Ntl"`, u64 `Display` at 0x1689420) have the same operations and size but a
  different instruction schedule. The same module compiles them (199 B each); they do not match and are not registered.

- 0x43565a0 tests word 0 for the niche 0x8000000000000000: if set it calls the function at slot +0x20 of the vtable
  at +0x8 with (+0x20, +0x10, +0x18), the drop slot of a `bytes` vtable; otherwise it tail-calls 0x4357a90. It has
  11 direct call sites in three unregistered functions (0x4326360, 0x433e7a0, 0x4345480).
- 0x44df440 returns when word 0 is the niche, otherwise calls 0x44e0cd0 for +0x0 and tail-calls 0x44e3970 for +0xe0
  (the cleanup path calls 0x44e3970 too). Its only caller is 0x447edf0 (owner table: risk).

- 0x45339a0 pops 0x28-byte list nodes from the list at +0x0 (head, tail, len), calls 0x3da66a0 for the `Vec` in each
  node, frees its buffer (0x38-byte elements) and the node. 0x3da66a0 is registered (RE-001-node115-foundation-nested-
  row-cleanup) as `<Vec<([u8; 20], Map<u64, u64>)> as Drop>::drop`. Its one caller is 0x4592030.

- 0x43756c0 (no relocations) is the std insertion sort of a `sort_by_key`: it aborts (ud2) unless 1 <= offset <= len,
  moves 32-byte elements (16 bytes copied whole, then an Option<u64> at +0x10) and orders them by the Option value with None
  read as 0. Its one direct call site, 0x3698622, lies in 0x36961e0 (owner table: assets).

- 0x4f38ef0 has no direct caller: its address is the GOT slot 0x64e51f8 (R_X86_64_RELATIVE), called from 0x23a0c70 in
  0x23a0af0 (owner table: foundation). It sizes the scratch as max(len - len/2, min(len, 0x7e02)), at least 0x30 elements of
  0xf8 bytes, calls drift::sort 0x4f84f70 with eager_sort = len <= 64, then the out-of-line `<Vec<T> as Drop>::drop` 0x5b4ff50
  and frees the buffer; the unwind path calls 0x4f2fc30 (registered as the drop of a Vec of 0xf8-byte tuples). drops.rs built
  at codegen-units 8 reproduces it; the codegen-units 16 objects alone give no relocation-qualified body (control in offline.log).

- 0x435a270, 0x43672a0, 0x438af30 and 0x4363500 compare 48-byte elements field by field: `memcmp` of 20 bytes at
  +0x18, then the word at +0x0 as a two-variant tag (ordering by tag subtraction, a u64 payload at +0x8 compared
  only when both tags are set), then a signed i64 at +0x10. The source is a derived `Ord` on
  `K { user: [u8; 20] newtype, a: enum { A, B(u64) }, b: i64 }` sorted with `sort()`; the names are stand-ins.
  0x438af30 calls 0x43672a0; 0x4363500 is called from 0x451e9b0 (collect, then sort; no owner row), whose only
  direct caller is the assets account selector 0x4479a20 (RE-004-account-selector-115). Hence component assets,
  dependency rust-core. The sibling `quicksort` 0x4279160 (2,401 B) and `drift::sort` 0x3de6820 are not registered
  by this packet.

Inference
---------

- The outer enum is `rayon_core::job::JobResult<T>` (`None`, `Ok(T)`, `Panic(Box<dyn Any + Send>)`): it has that
  layout and drop, and its callers are rayon job paths that own a `JobResult` (the `LocalKey::with` callers fit
  the rayon cold path, `LOCK_LATCH.with`). The value type T is a pair of `Option<E>`, which is what a `join` of two
  closures returning `Option<E>` stores. This is not proved further.
- E is not identified. The stand-in is a 46-variant enum with the drop-relevant layout only. The variants with
  small payloads (`u8`, `u32`) are needed for the byte-wide tag load; they are a build device.
- Build device: `drop_in_place::<E>` must have its own address taken (variant `keep_e`). Without it (variant
  `only`, negative control in the same build) the compiled outer drop is 352 B and does not test tag 0x2e before
  the inner switch; it matches nothing.

Method
------

1. drops.rs: stand-in types and a tikv-jemallocator-style global allocator calling `_rjem_sdallocx` (header from
   RE-002-i3929-rust-core-drop-layouts).
2. build.sh (copied from that packet): rustc 1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO,
   codegen-units 16; keeps the codegen-unit objects. Nothing is linked.
   drops_cgu4.rs is built the same way with codegen-units 4 into `cgu4/`. It holds ten variants of the 0x452c1b0
   row; variant `k_bt` reproduces #115. Build devices, each visible in offline.log: the stand-in value frees only
   plain buffers (so the `VecDeque::drop` call is known not to unwind, as in #115), a repr(C) part keeps the #115
   offsets with the #115 drop order, `BTreeMap` drop glue is address-taken and two more functions drop the
   VecDeque. The other nine variants are company code and controls: the codegen-unit split of the whole file
   decides the landing pads, and the k_bt variant alone (controls/kbt_only.rs, controls/run.sh) gives 141 or 209 B
   at codegen-units 1 to 8, never 176 B.
   For 0x4df7d90 the `btree_map::IntoIter::next` of both drop-free entry types is address-taken (the device of
   RE-001-i3929-rust-core-p06-userstates-drop), so the map drops are inlined around a shared `dying_next`.
   drops_sort48.rs (the 48-byte sort helpers) is built alone at codegen-units 16 into `sort48/`, so that it does
   not move the codegen-unit split of drops.rs.
   l4/ is a cargo package (log4rs =1.3.0 with all_components, tikv-jemallocator =0.6.0, ThinLTO, overflow checks,
   lockfile from RE-002-node115-zforks-wave3-byte-matches) whose main calls PatternEncoder::new; the drop glue of
   FormattedChunk is instantiated in crate l4 at 277 B, the #115 size. Its caller 0x474dc90 (drop of Chunk) is
   registered by RE-002-node115-zforks-wave3-byte-matches. Main labels its callee 0x474df40 as a "descriptor stream
   entry cleanup model, original type unknown"; in this build that callee is `drop_in_place::<[Chunk]>`.
3. pack.py runs tools/relmatch.py (copied from RE-002-i3929-rust-core-drop-layouts/tools, the rust-core lane
   matcher) and keeps each start in select.json whose best body is the selected type with no contradicted
   relocation. It writes bodies.bin, bodies.json, windows.json and the shard
   research/byte-windows/dep-rust-core-p07-drops.json, and pins the evidence digests.

Limits
------

- 0x43756c0 (`insertion_sort_shift_left`, module t43756c0) is no longer registered here: main registers the same
  extent from another compiled rebuild (node115-harness-rematch-06-43756c0). The module stays in drops.rs because it
  is part of the codegen-unit split that the 0x4f38ef0 match depends on.
- Credit is layout-equivalent only: offsets, tags, buffer element sizes, drop order and the relocation targets are
  pinned; E, T and Row are not identified. For 0x452c1b0 the codegen-unit device is a build artefact, not a claim
  about how #115 was partitioned. The Row field at +0x20 is called with the #115 Writer-drop copy, but its
  type is not claimed here.
- 0x46dc8b0 is first-party code (the typed-number `Debug` of the assets lane) and is registered as component
  `assets` without a dependency tag; its source is a reconstruction, as in RE-004-i3908-p02a-small-readers.
- Component `foundation`, dependency `rust-core` (compiler drop glue for a rayon_core type over an unidentified
  payload); no first-party credit and no gate change.

Reproduce
---------

```sh
sh research/work-items/RE-002-i3929-rust-core-p07-drops/build.sh "$TMPDIR/p07drops"
sh research/work-items/RE-002-i3929-rust-core-p07-drops/controls/run.sh "$TMPDIR/ctl"
python3 research/work-items/RE-002-i3929-rust-core-p07-drops/pack.py "$TMPDIR/p07drops"
python3 research/work-items/RE-002-i3929-rust-core-p07-drops/callers.py
python3 tools/run_tests.py --only tests/test_rust_core_p07_drops_115.py
```
