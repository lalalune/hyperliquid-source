# RE-002 node #115: VecDeque searches read from the node (partition_point, binary_search_by)

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS)
against the vendored `ruint` 1.21.1 (src/node115-db/vendor), emits two functions that equal three complete
`.eh_frame` FDEs of the node with no registered window at discovery. The bodies have no relocation fields and every
byte is equal. [records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and
their output. Every function name in the records starts with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `VecDeque::partition_point` | 1 | 2 | 880 | 880 |
| rust-alloc | `VecDeque::binary_search_by` | 1 | 1 | 372 | 372 |
| Total | | 2 | 3 | 1,252 | 1,252 |
<!-- /table -->

All three windows are dependency code (`rust-alloc`) and no first-party credit, and all are on the
`rust-alloc-p03` part list. The earlier part-list label (`VecDeque<(PriorityKey, usize)>`) does not fit the observed 64-byte rows.

## How the row was found

Observed in 0x24c4c30 (and 0x57f3400, an equal body):

- The deque is read as capacity, buffer, head and length; the two slices are searched one after the other.
- Rows are 64 bytes (index shifted by 6). Each probe compares the first 32 bytes of a row with the 32-byte key
  through `cmp` and three `sbb`, lowest word first: a little-endian 256-bit unsigned `<`. That is the borrow
  chain of `ruint`'s `algorithms::lt`, which `Uint<256, 4>::lt` uses.
- The other 32 bytes of a row are not read.

Stand-in: `VecDeque<(Uint<256, 4>, [u64; 4])>::partition_point(|(k, _)| k < key)` (src/lib.rs).

Observed in 0x24cc5b0 (`binary_search_by`):

- Rows are 56 bytes; the key is the first 4 bytes of a row, loaded as a dword and byte-swapped before an unsigned
  compare, which is the `Ord` of `[u8; 4]`; the compare result goes through `Ordering`.

Stand-in: `L1Map<[u8; 4], [u64; 6]>::get` of RE-001-node115-alt-l1map-rows (its ring arm calls
`binary_search_by(|(k, _)| k.cmp(key))`). The rows are `([u8; 4], [u64; 6])`, whose key rustc places at +0.
A sweep of other key types (`[u8; 20]`, `[u8; 32]`, `u64`, `u32`, `i64`, `[u64; 2]`) and value widths
(`[u64; 0]` to `[u64; 12]`) through the same `L1Map` methods found no further free FDE; it is not part of the committed probe and offline.log does not record it.

## Unknowns

- The value halves of the rows are layout stand-ins. Its callers (0x2dd20c0, 0x4de50a0) have no registered window, so
  the first-party owner of these queues is not shown.
- The node may use the `ruint` 1.21.1 or another release with the same `lt`; only this vendored copy was built.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_deque_search.py
```

The build is offline from vendored crates. Nothing is executed.
