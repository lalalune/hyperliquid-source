# RE-002 p04: alloc VecDeque<T>::spec_extend(vec::IntoIter<T>), 192-byte element

Issue 11389 (vendored crates, part p04). Two node 115 FDEs with the same shape (a50a5e50a3), allocated to the
vendored-crates parts by address proximity only, are rustc 1.95.0 sysroot code:
`<alloc::collections::vec_deque::VecDeque<T> as SpecExtend<T, alloc::vec::IntoIter<T>>>::spec_extend` with a
192-byte element (element size 0xc0 in the reserve call; byte length divided by 192 through 0xaaaaaaaaaaaaaaab).

## Observations (offline.log, census.json)

- The harness (`harness/`, rustc 1.95.0, opt-level 3, overflow-checks, ThinLTO, codegen-units 8, tikv-jemallocator
  0.6.0, bytes 1.11.1) calls `VecDeque<Item>::extend(Vec<Item>)` once. Its out-of-line `spec_extend` is 575 B.
- `census.py --generate` (the RE-002-i3929-pair-store-json-seq matcher: relocation-qualified masked equality, every
  relocation resolved in node 115, Location proof) matches it with exactly two uncompared node 115 FDEs:
  0x248b4b0 (575 B, 529 raw-equal) and 0x57c3090 (575 B, 538 raw-equal). One body serves both.
- Callees: the IntoIter drops 0x2823630 / 0x59d5a00 and the RawVecInner reserve 0x231e050 / 0x5963a10 are equal to
  the harness callees outside relocations; `_Unwind_Resume` is not compared.
- Direct callers: 0x248b4b0 from 0x29a6c8d; 0x57c3090 from 0x560200d and 0x560609d.

## Inferences and unknowns

- `Item` is a layout stand-in, not the node's type: a `repr(C)` struct of 192 bytes whose only drop is an
  `Option<bytes::Bytes>` at +0x28. That is what the node's IntoIter drop shows (vtable word at +0x28, drop slot +0x20
  called with data pointer, ptr and len). Without `repr(C)` rustc places the Bytes at +0 and the drop callee differs in
  one instruction (first build of this run, not committed). The real element type and its owning component are not
  established; the windows are registered as `rust-alloc` dependency code under `foundation`.
- The two copies differ only in their callees' addresses, i.e. two instantiations with distinct (layout-equal)
  element types; which types is unknown.

## Reproduce

`CARGO_TARGET_DIR=DIR python3 -B research/work-items/RE-002-p04-vecdeque-extend-intoiter/census.py --verify --rebuild`
(after one cargo build as in offline.log), or `--verify` offline. Test: `tests/test_p04_vecdeque_extend_115.py`.
