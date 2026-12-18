# RE-002 node #115: ring and tree rows collected into a vector, built with two or six codegen units

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 42 compiled Rust 1.95.0 `alloc` functions equal 77 complete `.eh_frame` FDEs (58,011 bytes) that had no
registered window: 35 copies of `Vec<row>::from_iter(vec_deque::IntoIter<row>)`, two
`Vec<(K,V)>::from_iter(btree_map::IntoIter<K,V>)`, one `<btree_map::IntoIter<K,V> as Drop>::drop`, one
`<vec::IntoIter<(K,V)> as Drop>::drop` and three `<Vec<T> as Drop>::drop` element loops. Every byte outside a relocation field and every exception table is equal.
The 518 relocation fields are resolved in the node, not filled in, so the windows are relocation-qualified and not
raw-equal. The first 42 windows (30,089 bytes) landed in e3273dfc2a and 24 more (23,276 bytes) in dcccab2f81, 5 more
(2,664 bytes) in 2381832e63, 2 more (1,506 bytes) in 678aeb737f; this update adds 4 element-loop windows (476 bytes). The code is tagged `rust-alloc`. It gives no first-party credit and closes no gate.

## Observations

- These functions copy both halves of a ring buffer into a new vector. The loop over the second half is unrolled four
  times and the first one is not.
- The form depends on how rustc splits the crate into codegen units. With the same source and row type, two units give
  the 639 bytes of `0x3daf1e0`. The other counts tried, 1, 3, 4, 6, 8 and 16, do not. [offline.log](offline.log) lists
  what each count gave.
- Rows whose element drop is a call that may unwind take another form, and it comes from six units. For
  `0x3db2f90` two units give 1,057 bytes, three give 1,172 and four give 737; six give its 1,109 bytes.
- [layouts.json](layouts.json) names one stand-in row type per function. Others of the same size also fit. For rows
  with a vector inside, the stand-in fixes the field offset and the element size, because both appear in the drop path.

- `<Vec<T> as Drop>::drop` for an element with out-of-line drop glue is a 119-byte loop that keeps dropping after an
  unwind. In #115 it is a function of its own (the same loop at `0x3da5370` is called from inside two large functions). The probe
  [probe_vecdrop.rs](probe_vecdrop.rs) gives that form with three or more codegen units; with one or two the loop is
  inlined into its caller (see the `loop` rows of the controls in [offline.log](offline.log)). Only the element size
  and the offset of the dropped field appear in the code: 0x2b8 and 0x510 bytes at offset 0
  (`0x5b4b300`, `0x3da7670`, `0x5b50470`) and 0x168 bytes at offset 0x10 (`0x5b4f2c0`). The same probe also equals
  `0x3da5370`, `0x5b4ee10` (0x158 bytes) and `0x3da7120` (0x160 bytes at 0x10), but other packets registered those
  first, so they are not listed here. The element-drop calls reach FDE starts whose types are not identified.

## Inferences and unknowns

- The likely mechanism is that the ring iterator is optimized in one unit and inlined into the vector code of another
  during ThinLTO. One related probe showed such a split in its unit listing. It was not checked for each crate here.
- The node was not necessarily built with two or six units. Those counts in a crate this small can give the same split.
- Key, value and owner of each window are unknown. The callers were not studied, so no map type is claimed.
- Two bodies that equal a matched one except that two unwind tails are not merged (`0x3dcce10`, `0x3db2500`) come
  from six units only when the crate also collects a `BTreeMap` of the same row into a vector (`probe_tree.rs`, the
  layouts with `"probe"` set). Without that function, unit counts 1 to 8, 10, 12 and 16 did not give that form. The
  same probe gives the three other new functions; `"pattern"` in a layout names which function is compared.
- `0x3daeee0` and `0x3db4610` are 48-byte rows: a 20-byte key at offset 0 and an 8-aligned 24-byte value whose
  `u32` at offset 8 is the niche for the end of the iterator. The stand-in value is `(u64, NonZeroU32, [u32; 3])`.
- Still open: `0x3dc38f0`, the third body of that form, was not reproduced. Other ring rows on this list were not reached.

## Checks

- Allocation, deallocation, capacity error and cleanup panic operands must reach their one known #115 function.
  Other operands must reach an FDE start or the named import, and one source symbol must not go to two places.
- The [test](../../../tests/test_node115_alloc_ring_row_units.py) replays the packet and checks that a changed code byte,
  a changed exception table and a swapped allocator symbol are rejected for each of the 39 functions. Functions
  without an allocation call swap the cleanup panic for `malloc` instead.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py --build work/ring-rows
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py --controls work/ring-controls
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py
python3 -B -m unittest tests/test_node115_alloc_ring_row_units.py
```

The first command needs Rust 1.95.0 for `x86_64-unknown-linux-gnu`. It compiles every layout and fails if a stored body
changes. Nothing is executed.
