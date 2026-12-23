# RE-002 · alloc-p04: six Vec collections at sixteen codegen units

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations (from #115 bytes)

* 0x4592030 (214 B) walks a linked list of 0x28-byte nodes, calls the row Vec drop 0x3da66a0 (registered by
  RE-001-node115-foundation-nested-row-cleanup for `([u8; 20], Map<u64, u64>)`, 56-byte rows) on each, frees
  `cap * 0x38` and the node, and on unwind calls the guard drop 0x45339a0: `<LinkedList<Vec<T>> as Drop>::drop`.
  Its callers are rayon reducers, so this is rayon unindexed collection (`ListVecFolder`, then `vec_append`).
* 0x3d73330 (252 B) allocates `(end - start) * 16` bytes from words +8 and +0x10 of the iterator and passes the
  whole iterator to an out-of-line fold (0x37bf240), whose body reads a reference at +0 and two words at +0x18 and
  +0x20: `Vec<(u64, u64)>::from_iter` over `Map<Map<Range<usize>, F1>, F2>` (F1 a reference, F2 two words).
  Callers: dex-registry 0x2bf2ed0, 0x54cfa90, 0x54d57b0 and orderbook 0x4479c90.
* 0x3d72990 (264 B) sizes a 24-byte-element Vec from a `vec::IntoIter` of 112-byte rows (pointer and end at
  +8 and +0x18), moves the iterator and one closure word into the fold 0x3d3a360, and on unwind drops the IntoIter
  (0x3d62d60: 112-byte rows, no-drop variant 0x1a2) and the `Vec<Option<String>>` (0x3d95060).
* 0x3d715e0 (345 B) calls 0x3da8440 for a first 16-byte item, allocates 4 items and loops; 0x3da8440 keeps a count
  at +0x80, two flags at +0x78/+0x79 and a string searcher at +0: `Vec<&str>::from_iter(str::SplitN<&str>)` and
  `SplitN::next`. Callers: action-wire 0x44b7020 and 0x44c83f0.
* 0x3d71420 (444 B) steps a slice of 32-byte rows, calls an out-of-line predicate (0x38dddb0) with the closure word at
  iterator +0x10, and collects 8-byte items from capacity 4: `Vec<&Row>::from_iter(Filter<slice::Iter<Row>, F>)`.
  Caller: abci 0x38c40f0.
* 0x3d6f370 (417 B) reads two (tag, pointer) pairs from its iterator, sizes 0-2 items and stores the non-null
  pointers: `Vec<&T>::from_iter(Chain<option::IntoIter<&T>, option::IntoIter<&T>>)`. Caller 0x38b97a0 (owner unknown).

## Implementation

Six bins, each its own crate, at `codegen-units = 16` (rustc 1.95.0, ThinLTO, tikv-jemallocator 0.6.0, rayon
1.10.0, `Cargo.lock`): `rayon_list.rs` repeats the nested-row-cleanup source so that the row Vec drop keeps the
shape registered at 0x3da66a0 and adds one `par_iter().filter().map().collect()`; `range_rows.rs` and
`vec_rows.rs` collect stand-in closures whose bodies are large enough that the fold stays out of line; `split_n.rs` collects
`s.splitn(n, SEP)`; `filter_refs.rs` filters with a predicate large enough to stay out of line;
`chain_opts.rs` chains two `Option<NonNull<u64>>` values.
Element and closure types are stand-ins: only sizes, alignment, iterator layout and drop shape are claimed.
`rebuild.py` is the rayon-extend packet module (object scan, comparison, relocation checks) pointed here.

## Result

`records.json`, `bodies.bin`: 5 #115 FDEs equal the compiled functions outside 32 relocation fields, 1,841 bytes:
0x3d73330, 0x3d72990 and 0x3d6f370 from_iter (252, 264, 417), and two found by `--discover`:
0x35c3710 rayon `ListVecFolder::complete` (289) and 0x3da8440
`SplitN<&str>::next` (619, `dependency: rust-core`). The LinkedList drop 0x4592030, the SplitN collect 0x3d715e0, the LinkedList DropGuard drop 0x45339a0 and the Filter from_iter 0x3d71420
also equal this build (`offline.log` sweep, lengths 214, 345, 180 and 444) but were registered meanwhile by other packets
(foundation-detached-node-unwind, action-wire-usd-subaccount-text, RE-002-i3929-rust-core-p07-drops, fp-abci node115-abci-archive-collector-3d71420) and are not credited here.
Every operand resolves consistently, no packet symbol stands for two #115 functions, exception tables are equal.
Components follow the callers: action-wire for 0x3d72990, 0x35c3710 and 0x3da8440 (owner table
and callers), dex-registry for 0x3d73330, foundation for 0x3d6f370 (caller owner unknown).

## Negative results

`offline.log` lists the lengths of the six collection bodies at the codegen-unit counts it builds. A first LinkedList probe with only the
row type and the collect (a scratch build, not part of this log) inlined the row Vec drop into the list drop.

## Unknowns

The real element and closure types behind 0x3d73330 and 0x3d72990, the separator behind 0x3d715e0 and the predicate behind 0x3d71420.

## Reproduce

`python3 -B research/work-items/RE-002-node115-alloc-p04-collect16/rebuild.py` replays the stored bodies;
`--build DIR` recompiles. `offline.py DIR` writes `offline.log`.
