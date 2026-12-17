# RE-002 node #115: ring rows collected into a vector, built with two codegen units

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 17 compiled copies of `Vec<row>::from_iter(vec_deque::IntoIter<row>)` equal 42 complete `.eh_frame` FDEs
(30,089 bytes) that had no registered window. Every byte outside a relocation field and every exception table is equal.
The 213 relocation fields are resolved in the node, not filled in, so the windows are relocation-qualified and not
raw-equal. The code is Rust 1.95.0 `alloc`, tagged `rust-alloc`. It gives no first-party credit and closes no gate.

## Observations

- These functions copy both halves of a ring buffer into a new vector. The loop over the second half is unrolled four
  times and the first one is not.
- The form depends on how rustc splits the crate into codegen units. With the same source and row type, two units give
  the 639 bytes of `0x3daf1e0`. The other counts tried, 1, 3, 4, 6, 8 and 16, do not. [offline.log](offline.log) lists
  what each count gave.
- [layouts.json](layouts.json) names one stand-in row type per function. Others of the same size also fit.

## Inferences and unknowns

- The likely mechanism is that the ring iterator is optimized in one unit and inlined into the vector code of another
  during ThinLTO. One related probe showed such a split in its unit listing. It was not checked for each crate here.
- The node was not necessarily built with two units. Two units in a crate this small can give the same split.
- Key, value and owner of each window are unknown. The callers were not studied, so no map type is claimed.
- Rows whose drop is called out of line are still open.

## Checks

- Allocation, deallocation, capacity error and cleanup panic operands must reach their one known #115 function.
  Other operands must reach an FDE start or the named import, and one source symbol must not go to two places.
- The [test](../../../tests/test_node115_alloc_ring_row_units.py) replays the packet and checks that a changed code byte,
  a changed exception table and a swapped allocator symbol are rejected for each of the 17 functions.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py --build work/ring-rows
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py --controls work/ring-controls
python3 -B research/work-items/RE-002-node115-alloc-ring-row-units/rebuild.py
python3 -B -m unittest tests/test_node115_alloc_ring_row_units.py
```

The first command needs Rust 1.95.0 for `x86_64-unknown-linux-gnu`. It compiles every layout and fails if a stored body
changes. Nothing is executed.
