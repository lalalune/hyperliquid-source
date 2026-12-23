# RE-002 node 115: Cloned fold and try_fold for VecDeque<(User, String)> and VecDeque<(User, Vec<_>)> (p05, issue #11390)

Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
locked rustc 1.95.0 builds only; nothing from the node is run.

## Result

Four windows, 2,893 bytes, compiled from source. Every byte outside the 30 relocation fields is equal (2,773 bytes
are equal before relocation), and all 30 fields resolve to equal references in node memory (`_rjem_malloc` and
`memcpy` GOT calls, `raw_vec::handle_error`, `panic_const_add_overflow` and the overflow-panic `Location`
in `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs`):

| Window | Bytes | Function | Caller |
| --- | ---: | --- | --- |
| `0x4fcfc60` | 844 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::fold` | `VecDeque::clone` `0x5851d00` |
| `0x4fd2870` | 623 | `Cloned<vec_deque::Iter<(User, String)>>::fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fde0d0` | 598 | `Cloned<vec_deque::Iter<(User, String)>>::try_fold` | `VecDeque::clone` `0x5831c90` |
| `0x4fe05c0` | 828 | `Cloned<vec_deque::Iter<(User, Vec<u64>)>>::try_fold` | `VecDeque::clone` `0x5851d00` |

`fold` is the `enumerate`/`for_each` half and `try_fold` the `Take` half of `VecDeque::write_iter_wrapping`; both
callers are already registered with layout-equivalent types. `0x4fde0d0` was registered first by this packet
(commit 076c84ea1f) from an earlier version of the harness that pinned four tuple types; the harness now pins only
the two types below, and the rebuild in `offline.log` reproduces all four bodies from it.
`offline.log` holds the build, the independent rebuild, the verification and the self-test behind these numbers.

## Method

`harness/` is a two-crate probe (MIT): the library `hl_fca_lib` at codegen-units 2 holds `VecDeque::clone` and
`VecDeque::extend(iter().cloned())` for `(User, Vec<u64>)` and `(User, String)`, and the binary `hl_fca_bin` sets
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

## Reproduce

```
bash research/work-items/RE-002-node115-p05-user-name-deque-fold/build.sh $TMPDIR/ud
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py rebuild $TMPDIR/ud/objects
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py self-test
```

`census.py record` writes `census.json`, `bodies.bin` and the shard
`research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json`; `register.py` pins the evidence digests in
`research/byte-windows.json`.
