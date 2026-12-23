# RE-002 node 115: Cloned fold and try_fold for three VecDeque element types (p05, issue #11390)

Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
locked rustc 1.95.0 builds only; nothing from the node is run.

## Result

Five windows, 3,685 bytes, compiled from source. Every byte outside the 36 relocation fields is equal (3,541 bytes
are equal before relocation), and all 36 fields resolve to equal references in node memory (`_rjem_malloc` and
`memcpy` GOT calls, `raw_vec::handle_error`, `panic_const_add_overflow` and the overflow-panic `Location`
in `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs`):

| Window | Bytes | Function | Caller |
| --- | ---: | --- | --- |
| `0x4fcfc60` | 844 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::fold` | `VecDeque::clone` `0x5851d00` |
| `0x4fd2870` | 623 | `Cloned<vec_deque::Iter<(User, String)>>::fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fd8460` | 792 | `Cloned<vec_deque::Iter<(K12, Vec<N4>)>>::try_fold` | `VecDeque::clone` `0x5836d20` |
| `0x4fde0d0` | 598 | `Cloned<vec_deque::Iter<(User, String)>>::try_fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fe05c0` | 828 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::try_fold` | `VecDeque::clone` `0x5851d00` |

`fold` is the `enumerate`/`for_each` half and `try_fold` the `Take` half of `VecDeque::write_iter_wrapping`; both
callers are already registered with layout-equivalent types. `0x4fde0d0` was registered first by this packet
(commit 076c84ea1f) from an earlier version of the harness that pinned four tuple types; the harnesses now pin only
the types below, and the rebuild in `offline.log` reproduces all five bodies from them.
`offline.log` holds the build, the independent rebuild, the verification and the self-test behind these numbers.

## Method

`harness/` and `harness-b/` are two-crate probes (MIT), built one after the other by `build.sh`. In `harness/` the library `hl_fca_lib` at codegen-units 2 holds `VecDeque::clone` and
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

## Reproduce

```
bash research/work-items/RE-002-node115-p05-user-name-deque-fold/build.sh $TMPDIR/ud
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py rebuild $TMPDIR/ud/objects
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py self-test
```

`census.py record` writes `census.json`, `bodies.bin` and the shard
`research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json`; `register.py` pins the evidence digests in
`research/byte-windows.json`.
