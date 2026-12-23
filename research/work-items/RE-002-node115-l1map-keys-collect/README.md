# RE-002 (#11390) - L1Map keys collected into a Vec, Vec::from_iter over L1MapIter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Seven complete `.eh_frame` FDEs (7 x 756 = 5,292 bytes) are relocation-qualified
matches of three compiled instances of
`<Vec<&K> as SpecFromIter<_, Map<L1MapIter<K, V>, keys closure>>>::from_iter`
for `L1Map<Unval<String>, [u64; N]>` with N = 2, 3, 4 (40-, 48- and 56-byte rows), from a rustc 1.95.0 ThinLTO
build at 3 codegen units (jemalloc 0.6.0, edition 2024). 5,093 bytes are
raw-equal; the other bytes lie inside the eight relocation fields
(`census.json`). Bodies are compiled from `ext/` and `app/`; no field value was
filled from #115.

| #115 | bytes | caller | btree `Iter::next` | `do_reserve_and_handle` |
|---|---|---|---|---|
| 0x23810d0 | 756 | 0x2c66fe0 (validate_map_single_dex, 40-byte stride) | 0x238c050 | 0x231e050 |
| 0x3d70750 | 756 | 0x446c200 (not identified) | 0x37cb5f0 | 0x43bd910 |
| 0x5b97c30 | 756 | 0x55e6410 and 0x55e7290 (validate_map_single_dex, 40-byte stride) | 0x5139c70 | 0x5963a10 |
| 0x236fc70 | 756 | 0x2c66730 (validate_map_single_dex, 48-byte stride) | 0x238b800 | 0x231e050 |
| 0x5b84ad0 | 756 | 0x55e6cb0 and 0x55e6fa0 (48-byte stride) | 0x5137a30 | 0x5963a10 |
| 0x2360840 | 756 | 0x2c66d00 (validate_map_single_dex, 56-byte stride) | 0x238d720 | 0x231e050 |
| 0x5ba1990 | 756 | 0x55e66f0 and 0x55e7570 (56-byte stride) | 0x51382d0 | 0x5963a10 |

`census.py` checks every relocation field of every copy: both `next` calls,
the reserve call, the GOT slots of jemalloc `malloc` (0x64df480) and `sdallocx`
(0x64df4a0) and of `alloc::raw_vec::handle_error` (0x64df498), and
`_Unwind_Resume`. All named callees are registered windows. The 32-byte-stride
instance (695 bytes, V = 8 bytes) matches 0x234b920, 0x2365db0, 0x5b9c450 and
0x5b9e930, which are already registered (dex-map-key-collect and its xcopy rows)
and are not claimed here (`stride32.py`).

## Source

`Cargo.toml`, `Cargo.lock`, `ext/` and `app/` are the sources of
RE-010-i3924-action-dispatch-map-single-dex-wave5 (which registers the callers)
with two changes, both needed for the 756-byte body:

- `L1MapIter` gets a `size_hint` that delegates to the inner iterator. Observed:
  in #115 the initial capacity is `max(4, lower + 1)` with `lower` read from the btree
  length (+0x40) or the two deque slice lengths, so the real iterator has one.
  Without it the unchanged RE-010 build gives 1,018 / 1,021-byte instances.
- `grow_other` (a `Vec<[u32; 3]>::reserve` user) is a stand-in company function.
  It keeps `do_reserve_and_handle` called with live element-layout arguments
  (`mov ecx,8; mov r8d,8` in the target). Without a caller of different size and
  alignment in the unit, LLVM propagates the constants away.

## Observations, inferences, unknowns

- Observed: tag 2 at +0 selects the deque arm; the deque arm is inline
  (`vec_deque::Iter::next` swaps `i1`/`i2` when `i1` is empty) and the btree arm
  calls `btree_map::Iter::next` out of line. Elements are 8-byte `&K` pointing at the
  row start.
- Inferred: each stride appears twice, once per crate that instantiates
  `validate_map_single_dex` (callers near 0x2c66xxx and 0x55e6xxx; their btree `next`
  copies differ). 0x3d70750 is the same generic for some L1Map with 40-byte rows;
  its caller 0x446c200 (24 KB) is not identified, so its K and V are unverified and
  it is tagged component `foundation`. All three are generic `alloc` code
  (dependency `rust-alloc`), not first-party credit.
- Build pins (`offline.log`, `sweep.sh`): 3 or 4 codegen units give the body;
  2, 5, 8 and 16 give 1,125..1,162-byte instances.

## Reproduce

    build.sh OUT                      (two identical builds, OUT/a and OUT/b)
    python3 census.py --write OUT/a OUT/b
    python3 census.py                 (verify stored records against the target)
    sweep.sh OUT2 2 3 4 5 8 16        (codegen-unit pins)
    python3 stride32.py OUT/a         (control: 695-byte instance vs the registered 32-byte-stride rows)
    python3 tools/run_tests.py --only tests/test_l1map_keys_collect_115.py
