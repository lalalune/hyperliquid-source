# RE-002 node 115: Cloned::try_fold for VecDeque<(User, String)> (p05, issue #11390)

Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and
locked rustc 1.95.0 builds only; nothing from the node is run.

## Result

One window, 598 bytes, compiled from source: `0x4fde0d0..0x4fde326` is
`<core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(User, String)>> as Iterator>::try_fold`,
the `Take` half of `VecDeque::write_iter_wrapping`, which `VecDeque<(User, String)>::clone` (`0x5831c90`, already
registered with layout-equivalent types) calls. Every byte outside the 7 relocation fields is equal (570 bytes are
equal before relocation), and all 7 fields resolve to equal references in node memory: two `_rjem_malloc` and two
`memcpy` GOT calls, the two `raw_vec::handle_error` calls and the overflow-panic `Location` in
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs` line 141, column 17.
`offline.log` holds the build, the independent rebuild, the verification and the self-test behind these numbers.

## Method

`harness/` is a two-crate probe (MIT): the library `hl_fca_lib` at codegen-units 2 holds `VecDeque::clone` and
`VecDeque::extend(iter().cloned())` for `(User, String)`, and the binary `hl_fca_bin` sets tikv-jemallocator 0.6.0 as
the global allocator. Library codegen-units 2 is the setting in which this `try_fold` stays out of line, taken from
an earlier package-foldctx probe. `build.sh` maps the local rust-src path back to `/rustc/<commit>`, because
an installed rust-src component otherwise puts the local sysroot path in the panic `Location`.

How the element type was found (observations): the clone copies a 48-byte element, a `String` (capacity set to
the length, pointer, length) at `+0x18` and 20 bytes at `+0`, which this function copies as 16 + 4 bytes. The
20-byte `User` newtype over `[u8; 20]`, declared before the `String`, gives this body (in the type sweep `[u32; 5]`
gives the same bytes; `(String, User)` and 24-byte keys do not). The sweep builds are scratch work and not in the log.

## Attribution and unknowns

- Dependency `rust-core` (the `Cloned` adapter); component `foundation`, like the `VecDeque` clone that calls it.
- Inferred, not proven: the element is the small store of an `L1Map<User, String>`. The recovered state harnesses
  RE-008-node115-container-instances and RE-010-i3919-exchange-state-readers have one such map,
  `Exchange::user_to_display_name`. `User` here is a layout stand-in for `User(Address)`.
- The `fold` half of the same clone (`0x4fd2870`, 623 bytes) is not matched: this probe emits 670 bytes, because it
  loads the 20-byte key before the `String` allocation, while node 115 copies it after.

## Reproduce

```
bash research/work-items/RE-002-node115-p05-user-name-deque-fold/build.sh $TMPDIR/ud
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py rebuild $TMPDIR/ud/objects
python3 research/work-items/RE-002-node115-p05-user-name-deque-fold/census.py self-test
```

`census.py record` writes `census.json`, `bodies.bin` and the shard
`research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json`; `register.py` pins the evidence digests in
`research/byte-windows.json`.
