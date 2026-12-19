# RE-001 node #115: Vec<X>::extend from Arc pairs mapped into an enum variant

Issue #11390, part rust-alloc-p02. Node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One probe program (src/main.rs), built with cargo and Rust 1.95.0 (ThinLTO, 16 codegen units,
tikv-jemallocator 0.6.0), emits `<Vec<X>>::extend_trusted::<Map<vec::IntoIter<(Arc<u64>, Arc<u64>)>, X::B>>`, which equals
the complete `.eh_frame` FDE at 0x2317460 (206 bytes) that had no registered window. Every byte outside the five relocation
fields and the exception table are equal; every operand resolves to one node function ([records.json](records.json);
commands and output in [offline.log](offline.log)). The window is on the rust-alloc-p02 part list.

The function item is `alloc::vec::Vec::extend_trusted`, so the window carries `dependency: rust-alloc` (component field
`foundation`, as for the other alloc shards) and gives no first-party credit.

## Observations

- Each 16-byte source row is stored at offset 8 of a 0x178-byte element whose first word is set to 0x8000000000000000:
  the pair variant of an enum whose other variant starts with a `Vec` (capacity niche). The stand-in is
  `enum X { A(Big), B((Arc<u64>, Arc<u64>)) }` with `Big = { Vec<u8>, [u64; 44] }`.
- The source vector's iterator is dropped by an out-of-line `<vec::IntoIter<_> as Drop>::drop` (node 0x2827540, operand of
  the record), which this packet does not rebuild.

## Inferences and unknowns

- The enum and the Arc targets are stand-ins with the observed sizes and niche; the node's types are not identified here.
  The registered label of 0x2827540 names consensus Arc handles.
- The node was not necessarily built with 16 codegen units.

## Replay

    python3 -B research/work-items/RE-001-node115-alloc-arc-pair-extend/rebuild.py              (stored bodies against the node)
    python3 -B research/work-items/RE-001-node115-alloc-arc-pair-extend/rebuild.py --build DIR  (rebuild with cargo, offline, locked)
    python3 -B research/work-items/RE-001-node115-alloc-arc-pair-extend/register.py             (shard and digests)
    python3 tools/run_tests.py --only tests/test_node115_alloc_arc_pair_extend.py

The comparison, operand resolution and exception-table checks are the unchanged code of RE-001-node115-alt-l1map-rows,
imported through RE-001-node115-alt-l1map-ops, as in RE-001-node115-alloc-sweep-rows. New code is MIT.
