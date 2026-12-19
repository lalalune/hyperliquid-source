# RE-002 node #115: VecDeque::partition_point over rows keyed by a 256-bit integer

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS)
against the vendored `ruint` 1.21.1 (src/node115-db/vendor), emits one function that equals two complete
`.eh_frame` FDEs of the node with no registered window at discovery. The body has no relocation fields and every
byte is equal. [records.json](records.json) has each comparison; [offline.log](offline.log) has the commands and
their output. The function name in the records starts with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `VecDeque::partition_point` | 1 | 2 | 880 | 880 |
| Total | | 1 | 2 | 880 | 880 |
<!-- /table -->

Both windows are dependency code (`rust-alloc`) and no first-party credit, and both are on the `rust-alloc-p03`
part list. The earlier part-list label (`VecDeque<(PriorityKey, usize)>`) does not fit the observed 64-byte rows.

## How the row was found

Observed in 0x24c4c30 (and 0x57f3400, an equal body):

- The deque is read as capacity, buffer, head and length; the two slices are searched one after the other.
- Rows are 64 bytes (index shifted by 6). Each probe compares the first 32 bytes of a row with the 32-byte key
  through `cmp` and three `sbb`, lowest word first: a little-endian 256-bit unsigned `<`. That is the borrow
  chain of `ruint`'s `algorithms::lt`, which `Uint<256, 4>::lt` uses.
- The other 32 bytes of a row are not read.

Stand-in: `VecDeque<(Uint<256, 4>, [u64; 4])>::partition_point(|(k, _)| k < key)` (src/lib.rs).

## Unknowns

- The second half of the row is a layout stand-in. Its callers (0x2dd20c0, 0x4de50a0) have no registered window, so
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
