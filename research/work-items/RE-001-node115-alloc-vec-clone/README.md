# RE-001 node #115: Vec<T>::clone for elements with out-of-line clone and drop

Issue #11390, part rust-alloc-p02. Node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One probe program (src/main.rs), built with cargo and Rust 1.95.0 (ThinLTO, tikv-jemallocator 0.6.0) in two
profiles that differ only in the codegen-unit count (release: 2, u16: 16), emits five `<alloc::vec::Vec<T> as Clone>::clone`
functions that equal five complete `.eh_frame` FDEs of the node that had no registered window. Every byte outside the
relocation fields and the exception tables are equal; every operand resolves to one node function
([records.json](records.json); commands and output in [offline.log](offline.log)).

| Window | Bytes | Element (stand-in) | Profile |
| --- | ---: | --- | --- |
| 0x2322710 | 266 | 336 bytes, align 16 (`A<42>`) | release (2 units) |
| 0x2322b20 | 266 | 168 bytes, align 8 (`T<21>`) | release (2 units) |
| 0x2322f80 | 262 | 768 bytes, align 8 (`T<96>`) | release (2 units) |
| 0x5b45d00 | 294 | 768 bytes, align 8 (`T<96>`) | u16 (16 units) |
| 0x5b49740 | 298 | 168 bytes, align 8 (`T<21>`) | u16 (16 units) |
| Total | 1,386 | | |

All five windows are dependency code (`dependency: rust-alloc`, component field `foundation` as for the other alloc
shards) and give no first-party credit. The first three are on the rust-alloc-p02 part list; 0x5b45d00 and 0x5b49740
are on other part lists and are registered here because the same probe reproduces them.

## Observations

- The element size is the `imul`/`memcpy` length; the alignment is the first `handle_error` argument and the dangling
  pointer of the empty vector. Each element is cloned by a direct call, and the unwind path drops the partly built
  vector with an out-of-line `drop_in_place::<Vec<T>>`. The stand-in element therefore has an `#[inline(never)]` Clone and Drop
  that call undefined functions (`ocl`, `odrop`); the link ignores the unresolved symbols and the program is never run.
- The two forms differ in the length check: the release-profile bodies (0x2322...) have no capacity-overflow test before
  the allocation, the u16 bodies (0x5b4...) have one. In this probe the first form appears with a second user of the element
  type, `<[T]>::to_vec`, next to the `Vec::clone` user; that is a build device, not a claim about the node's callers.

## Inferences and unknowns

- The element types are stand-ins with the observed size and alignment. The node's element clone and drop functions
  (the operands of each record in records.json) differ per window and are not identified here.
- The node was not necessarily built with 2 or 16 codegen units; these counts give the needed unit split in this small crate.

## Replay

    python3 -B research/work-items/RE-001-node115-alloc-vec-clone/rebuild.py              (stored bodies against the node)
    python3 -B research/work-items/RE-001-node115-alloc-vec-clone/rebuild.py --build DIR  (rebuild with cargo, offline, locked)
    python3 -B research/work-items/RE-001-node115-alloc-vec-clone/register.py             (shard and digests)
    python3 tools/run_tests.py --only tests/test_node115_alloc_vec_clone.py

The comparison, operand resolution and exception-table checks are the unchanged code of RE-001-node115-alt-l1map-rows,
imported through RE-001-node115-alt-l1map-ops, as in RE-001-node115-alloc-sweep-rows. New code is MIT.
