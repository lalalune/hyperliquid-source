# RE-001 node #115: Vec<&K>::extend over the keys of an L1Map

Issue #11390, part rust-alloc-p02. Node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One probe program (src/main.rs), built with cargo and Rust 1.95.0 (ThinLTO, 16 codegen units,
tikv-jemallocator 0.6.0), emits `<Vec<&[u8; 20]>>::extend_desugared::<Map<l1_map::Iter<[u8; 20], [u64; 3]>, _>>`, which
equals two complete `.eh_frame` FDEs of the node that had no registered window: 0x2317530 and 0x5b2bee0, 292 bytes each,
584 bytes in all. Every byte outside the four relocation fields and the exception tables are equal; every operand resolves
to one node function ([records.json](records.json); commands and output in [offline.log](offline.log)). Both windows are on
the rust-alloc-p02 part list.

The function item is `alloc::vec::Vec::extend_desugared`, so the windows carry `dependency: rust-alloc` (component field
`foundation`, as for the other alloc shards) and give no first-party credit. The iterator is the `Iter` enum of
src/node115-base/src/l1_map.rs (included with `#[path]`), mapped with `|(k, _)| k`.

## Observations

- In both node functions the iterator is tested for the ring variant (`cmp dword ptr [rbx], 2`); the ring branch steps
  48 bytes and pushes the row address, the tree branch calls an out-of-line `btree_map::Iter::next` (0x238b800 and
  0x5137a30) and pushes the key reference. The remaining-length arithmetic divides by 48.
- The node caller of 0x2317530 (inside 0x2c47660) builds the iterator with the out-of-line `L1Map::iter` 0x2d55b30 and
  then calls this function with an existing vector, so the probe uses `Vec::extend`, not `collect`.
- The program also compiles six other row layouts; the discovery run finds node FDEs equal only to the `[u8; 20]` key
  with the `[u64; 3]` value (one function, two windows; see offline.log).

## Inferences and unknowns

- The key and value are stand-ins with the observed row size and key position. A 20-byte key fits an address, but
  the node's map type is not identified here.
- The node was not necessarily built with 16 codegen units.

## Replay

    python3 -B research/work-items/RE-001-node115-alloc-l1map-key-extend/rebuild.py              (stored bodies against the node)
    python3 -B research/work-items/RE-001-node115-alloc-l1map-key-extend/rebuild.py --build DIR  (rebuild with cargo, offline, locked)
    python3 -B research/work-items/RE-001-node115-alloc-l1map-key-extend/register.py             (shard and digests)
    python3 tools/run_tests.py --only tests/test_node115_alloc_l1map_key_extend.py

The comparison, operand resolution and exception-table checks are the unchanged code of RE-001-node115-alt-l1map-rows,
imported through RE-001-node115-alt-l1map-ops, as in RE-001-node115-alloc-sweep-rows. New code is MIT.
