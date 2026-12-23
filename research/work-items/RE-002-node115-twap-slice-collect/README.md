# RE-002 (#11390) - TWAP due-batch slice collector, Vec::from_iter over FilterMap

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Four complete `.eh_frame` FDEs (4 x 1,077 = 4,308 bytes) are relocation-qualified
matches of four compiled instances of
`<Vec<T> as SpecFromIterNested<T, FilterMap<vec::IntoIter<P>, F>>>::from_iter`
from a rustc 1.95.0 ThinLTO build at 3 codegen units (jemalloc, opt-level 3,
overflow checks on). 4,176 bytes are raw-equal; in each body the 33 other bytes
lie inside its ten relocation fields (`census.json`). The bodies are compiled
from `src/main.rs`; no field value was filled from #115.

| #115 | bytes | caller (TWAP due drain) | slice body reached by both closure calls |
|---|---|---|---|
| 0x5b2ee50 | 1077 | 0x5a15bb0 | 0x5a32be0 |
| 0x5b2f650 | 1077 | 0x5a16040 | 0x5a305e0 |
| 0x5b2fd20 | 1077 | 0x5a15720 | 0x5a31640 |
| 0x5b315b0 | 1077 | 0x5a15290 | 0x5a33760 |

`census.py` checks every relocation field of every copy against #115: both
closure calls reach that copy slice body (the table in
`RE-006-node115-twap-advance-source/due-batch`), the GOT slots of the statically
linked jemalloc `malloc` (0x64df480) and `sdallocx` (0x64df4a0) and of
`alloc::raw_vec::handle_error` (0x64df498), the direct call to
`RawVecInner::reserve::do_reserve_and_handle` 0x5963a10 (registered
node115-coll-w12-5963a10) and `_Unwind_Resume`.

## Observations, inferences, unknowns

- Observed: each drain calls its collector once (0x5a156dd, 0x5a15b6d,
  0x5a15ffd, 0x5a1648d). The collector reads an 0x50-byte iterator: a
  `vec::IntoIter` of 32-byte, drop-free items followed by a 0x30-byte closure.
  When the first `next()` returns tag 2 it frees the source buffer (`cap << 5`) and
  returns an empty Vec; otherwise it allocates 0x1c0 bytes (4 x 0x70) and
  pushes 0x70-byte elements, growing through `do_reserve_and_handle(len, 1, 8, 0x70)`.
  The closure is called through a separate function that receives a pointer to
  a pointer to the closure (the `&mut F` shim with the closure body inlined).
- Inferred: the source is `pairs.into_iter().filter_map(|p| slice(p)).collect::<Vec<_>>()`
  in the TWAP scheduler (orderbook), with `Option<Slice>` niche-encoded in an
  8-byte two-valued field at offset 0 (`None` = 2). The windows are generic
  `alloc` code instantiated for orderbook types, so they are tagged component
  `orderbook`, dependency `rust-alloc`, not first-party credit.
- Build pins (`offline.log`, `sweep.sh`): 1 or 2 codegen units inline
  `FilterMap::next` differently (no 1,077-byte body); 3, 8 and 16 all give the four
  census bodies. The closure must stay out of line from `from_iter`. In the probe
  it is a stand-in, sized so that it does; its own body is not compared.
- Unknown: the real `Slice` field list and closure captures beyond their sizes
  (112 and 48 bytes), and the slice bodies themselves (see RE-006-twap-slice-115).
  Which instance pairs with which copy does not matter, because the four
  compiled bodies are byte-identical outside relocations; `census.py` pairs
  them in symbol order.

## Reproduce

    build.sh OUT                      (two identical builds, OUT/a and OUT/b)
    python3 census.py --write OUT/a OUT/b
    python3 census.py                 (verify stored records against #115)
    sweep.sh OUT2 1 2 3 8 16          (codegen-unit pins)
    python3 tools/run_tests.py --only tests/test_twap_slice_collect_115.py
