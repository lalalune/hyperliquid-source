# RE-002 node #115: VecDeque::binary_search_by in an L1Map ring lookup

Issue #11390, part `rust-alloc-p03`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One probe library, compiled with Rust 1.95.0 (ThinLTO, jemalloc, 16 codegen units; rebuild.py BUILDS),
emits one function that equals the complete `.eh_frame` FDE at 0x24cc5b0, which had no registered window at
discovery. The body has no relocation fields and every byte is equal. [records.json](records.json) has the
comparison; [offline.log](offline.log) has the commands and their output. The function name in the records starts
with the build that emitted it (`full-16:`).

<!-- table -->
| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `VecDeque::binary_search_by` | 1 | 1 | 372 | 372 |
| Total | | 1 | 1 | 372 | 372 |
<!-- /table -->

The window is dependency code (`rust-alloc`) and no first-party credit; it is on the `rust-alloc-p03` part list.

## How the row was found

Observed in 0x24cc5b0:

- The deque is read as capacity, buffer, head and length; the two slices are searched one after the other.
- Rows are 56 bytes; the key is the first 4 bytes of a row, loaded as a dword and byte-swapped before an unsigned
  compare, which is the `Ord` of `[u8; 4]`; the compare result goes through `Ordering`.

Stand-in: `L1Map<[u8; 4], [u64; 6]>::get` of RE-001-node115-alt-l1map-rows, whose ring arm calls
`binary_search_by(|(k, _)| k.cmp(key))`. The rows are `([u8; 4], [u64; 6])`, whose key rustc places at +0.

## Negative results

These come from probe variants built during the work; rebuild.py does not rebuild them and offline.log does not
record them.

- A sweep of other key types (`[u8; 20]`, `[u8; 32]`, `u64`, `u32`, `i64`, `[u64; 2]`) and value widths
  (`[u64; 0]` to `[u64; 12]`) through the same `L1Map` methods found no further free FDE.
- An earlier version of this packet also matched `VecDeque::partition_point` at 0x24c4c30 and 0x57f3400 (rows keyed
  by `ruint` `Uint<256, 4>`); RE-001-node115-foundation-split-off-u256 registered those two windows first, so
  they are not part of this packet.

## Unknowns

- The value half of the row is a layout stand-in. Which first-party map holds these rows is not shown.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/rebuild.py --build BUILD
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/rebuild.py
python3 -B research/work-items/RE-002-node115-alloc-p03-deque-search/register.py
python3 -B tools/run_tests.py --only tests/test_node115_alloc_p03_deque_search.py
```

The build is offline from vendored crates. Nothing is executed.
