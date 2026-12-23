# RE-002 node 115: Cloned fold and try_fold for seven VecDeque element types (p05, issue #11390)

Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
locked rustc 1.95.0 builds only; nothing from the node is run.

## Result

Ten windows, 8,173 bytes, compiled from source. Every byte outside the 76 relocation fields is equal (7,889 bytes
are equal before relocation). In the five windows of the first table all 36 fields resolve to equal references in node memory (`_rjem_malloc` and
`memcpy` GOT calls, `raw_vec::handle_error`, `panic_const_add_overflow` and the overflow-panic `Location`
in `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs`):

| Window | Bytes | Function | Caller |
| --- | ---: | --- | --- |
| `0x4fcfc60` | 844 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::fold` | `VecDeque::clone` `0x5851d00` |
| `0x4fd2870` | 623 | `Cloned<vec_deque::Iter<(User, String)>>::fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fd8460` | 792 | `Cloned<vec_deque::Iter<(K12, Vec<N4>)>>::try_fold` | `VecDeque::clone` `0x5836d20` |
| `0x4fde0d0` | 598 | `Cloned<vec_deque::Iter<(User, String)>>::try_fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fe05c0` | 828 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::try_fold` | `VecDeque::clone` `0x5851d00` |

Five more windows (added 2026-12-23, `harness-c/` to `harness-f/`) are folds for the small store of L1Maps whose values
are the 72-byte layouts of RE-001-node115-alloc-l1map-set-clone-subtree (`0x4fd6d30` and `0x4fd8ae0` are the same code twice):

| Window | Bytes | Function | Node 115 callees | Caller |
| --- | ---: | --- | --- | --- |
| `0x4fd6d30` | 877 | `Cloned<vec_deque::Iter<(u64, V72)>>::try_fold` | `clone_subtree` `0x522afe0`, `VecDeque::clone` `0x584e2e0` | `VecDeque::clone` `0x583abf0` |
| `0x4fd8ae0` | 877 | `Cloned<vec_deque::Iter<(u64, V72)>>::try_fold` | `clone_subtree` `0x522afe0`, `VecDeque::clone` `0x5856880` | `VecDeque::clone` `0x5855b80` |
| `0x4fd73d0` | 871 | `Cloned<vec_deque::Iter<([u8; 32], V72)>>::try_fold` (`harness-d`) | `clone_subtree` `0x521a4f0`, `VecDeque::clone` `0x58396d0` | `VecDeque::clone` `0x584c980` |
| `0x4fe0ad0` | 887 | `Cloned<vec_deque::Iter<([u8; 32], W8)>>::try_fold` (`harness-e`) | `clone_subtree` `0x5226870`, `VecDeque::clone` `0x5849e20` | `VecDeque::clone` `0x58466a0` |
| `0x4fdae40` | 976 | `Cloned<vec_deque::Iter<([u8; 64], W8b)>>::try_fold` (`harness-f`) | `clone_subtree` `0x5225e10`, `VecDeque::clone` `0x5848700` | `VecDeque::clone` `0x5845240` |

Their bodies are equal outside the 40 relocation fields, and the build reproduces them, but call fields in each
are **differing callees** (four in each of the first three, two in `0x4fe0ad0` and `0x4fdae40`): the probe's inner
`clone_subtree` and/or `VecDeque::clone` are other monomorphizations than the node 115 targets (FDEs of 1,302 and
1,216 bytes, registered elsewhere with their own stand-in types). `census.py` accepts this only for these five addresses and lists every such field under
`callee_differences` in `census.json`; the last command in `offline.log` prints them. The other relocation fields
(allocator, `memcpy`, panics) resolve to equal references.
`fold` is the `enumerate`/`for_each` half and `try_fold` the `Take` half of `VecDeque::write_iter_wrapping`; both
callers are already registered with layout-equivalent types. `0x4fde0d0` was registered first by this packet
(commit 076c84ea1f) from an earlier version of the harness that pinned four tuple types; the harnesses now pin only
the types below, and the rebuild in `offline.log` reproduces all five bodies from them.
`offline.log` holds the build, the independent rebuild, the verification and the self-test behind these numbers.

## Method

`harness/`, `harness-b/` and `harness-c/` are two-crate probes (MIT), built one after the other by `build.sh`.
`harness-c/` pins `(u64, V72)` and `(User, String)` and also holds `BTreeMap<u64, V72>::clone`, the tree form of the
same `L1Map<u64, V72>`; without that function the `(u64, V72)` element clone stays out of line and the `try_fold`
shrinks. `harness-d/`, `harness-e/` and `harness-f/` do the same for `([u8; 32], V72)`, `([u8; 32], W8)` and
`([u8; 64], W8b)`, each with only its own tree-form clone: with several tree-form clones in one library none of the
folds came out right (scratch builds, not in the log). The same recipe for `([u8; 20], VB)` (fold `0x4fd63a0`,
callees `0x523b5b0` / `0x58328b0`) gave no match and is not registered. `V72`, `L1Map` and `P2` are the layout stand-ins of RE-001-node115-alloc-l1map-set-clone-subtree, whose
clone_subtree windows 0x5210640 / 0x5230e20 hold the same 72-byte value. In `harness/` the library `hl_fca_lib` at codegen-units 2 holds `VecDeque::clone` and
`VecDeque::extend(iter().cloned())` for `(User, Vec<u64>)` and `(User, String)`; `harness-b/` pins `(K12, Vec<N4>)` and `(User, String)` instead, because a
third pinned type changes the `fold` bodies of `harness/` (see below). The binary `hl_fca_bin` sets
tikv-jemallocator 0.6.0 as the global allocator. `build.sh` maps the local rust-src path back to `/rustc/<commit>`,
because an installed rust-src component otherwise puts the local sysroot path in the panic `Location`.

How the element types were found (observations): both elements are 48 bytes, with 20 bytes at `+0` (the `try_fold`
copies them as 16 + 4 bytes) and a `String` or a `Vec` of 8-byte elements (capacity check against
`0x1fffffffffffffff`) at `+0x18`. In the `Vec` case the key is loaded before the allocation, in the `String` case
after it. Which tuple types are pinned changes the result: with six or more pinned tuple types the `(User, String)`
`fold` came out 670 bytes, because the key load moved before the allocation. Those sweep builds are scratch work and
not in the log.

## Attribution and unknowns

- Dependency `rust-core` (the `Cloned` adapter); component `foundation`, like the `VecDeque` clones that call them.
- Inferred, not proven: the `(User, String)` element is the small store of an `L1Map<User, String>`. The recovered
  state harnesses RE-008-node115-container-instances and RE-010-i3919-exchange-state-readers have one such map,
  `Exchange::user_to_display_name`. `User` here is a layout stand-in for `User(Address)`.
- Unknown: the map that holds `(User, Vec<_>)`; `u64` stands in for its 8-byte Copy element.
- Unknown: the types behind `(K12, Vec<N4>)`: a 12-byte Copy key (copied as 8 + 4 bytes; a time value of three
  32-bit fields would fit) and a `Vec` of 32-byte elements whose `Clone` is not `Copy` (cloned in a loop).

- Observed for `0x4fd6d30` / `0x4fd8ae0`: 80-byte elements, a `u64` at `+0`, a 32-byte two-form map at `+8`
  (`0x8000000000000000` in its first word selects the B-tree form, cloned inline with a root `unwrap` and a call to
  `clone_subtree`; otherwise the ring form is cloned by an out-of-line `VecDeque::clone`) and a tag byte at `+0x28`
  with 32 payload bytes at `+0x29`. Unknown: the owning map and the real key/value types of the inner map (96-byte
  entries); `V72` is a layout stand-in. Likewise for `0x4fd73d0`, `0x4fe0ad0` and `0x4fdae40` (keys and values of
  the 32- and 64-byte-keyed maps are layout stand-ins).

## Reproduce

```
bash research/work-items/RE-002-node115-p05-user-name-deque-fold/build.sh $TMPDIR/ud
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py rebuild $TMPDIR/ud/objects
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py self-test
```

`census.py record` writes `census.json`, `bodies.bin` and the shard
`research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json`; `register.py` pins the evidence digests in
`research/byte-windows.json`.
