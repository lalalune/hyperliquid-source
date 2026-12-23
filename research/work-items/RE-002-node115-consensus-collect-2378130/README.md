# RE-002 (#11390) - Vec::from_iter over a slice map for the consensus caller 0x2e098e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One complete `.eh_frame` FDE, 0x2378130..0x237821b (235 bytes), is a relocation-qualified
match of one compiled instance of
`<Vec<T> as SpecFromIterNested<T, Map<slice::Iter<'_, U>, F>>>::from_iter` (the TrustedLen path)
from a rustc 1.95.0 ThinLTO build at 2 codegen units (jemalloc, opt-level 3, overflow checks on).
208 bytes are raw-equal; the other 27 lie inside the seven relocation fields (`census.json`).
The body is compiled from `src/main.rs`; no field value was filled from #115.
The type arguments are layout-equivalent stand-ins, not the real consensus types.

`census.py` checks every relocation field against #115: the GOT slots of
`alloc::raw_vec::handle_error` (0x64df498, twice), jemalloc `malloc` (0x64df480) and
`core::panicking::panic_in_cleanup` (0x64df4c0), the direct calls to the out-of-line
`Map::fold` 0x294af20 (not compared) and to `drop_in_place::<Vec<T>>` 0x23121e0
(registered node115-vecdrop-variant-23121e0, element size 0x168), and `_Unwind_Resume`.

## Observations, inferences, unknowns

- Observed: the only direct caller is 0x2e098e0 (30,816-byte function that calls the consensus
  vote/timeout functions 0x2e08750, 0x2e08a00 and 0x2e154e0). The collector reads a slice
  iterator (`[rsi]`, `[rsi+8]`) with 40-byte items, allocates `9 * (end - begin)` bytes
  (360-byte elements), and passes the iterator and a `SetLenOnDrop` to the fold 0x294af20;
  on unwind it drops the partial Vec through 0x23121e0. The fold reads three captured
  references at +0x10, +0x18 and +0x20 of the iterator and copies 20 bytes of each item.
- Observed (`offline.log`, `sweep.sh`): at 2 codegen units the body is byte-identical
  outside relocations; at 8 and 16 units a 235-byte body is emitted that computes
  `lea r14, [r15 + r15*8]` after the capacity check instead of before it, so it does not
  match; at 1 and 3 units from_iter is not emitted out of line.
- Inferred: the window is generic `alloc` code instantiated for consensus types, so it is
  tagged component `consensus`, dependency `rust-alloc`, not first-party credit.
- Unknown: the real element types (only the sizes 40 and 360, the drop glue and the
  captures are fixed by the code) and the fold body 0x294af20.

## Reproduce

    build.sh OUT                      (two identical builds, OUT/a and OUT/b)
    python3 census.py --write OUT/a OUT/b
    python3 census.py                 (verify stored records against #115)
    sweep.sh OUT2 1 2 3 8 16          (codegen-unit pins)
    python3 tools/run_tests.py --only tests/test_consensus_collect_2378130_115.py
