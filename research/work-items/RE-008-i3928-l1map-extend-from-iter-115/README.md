# L1Map::from_iter, Vec::new + extend form (0x3c6d480..0x3c6dabb), node 115

Status: four complete functions match outside relocations (1,574 B; 1,406 of
1,406 non-relocation bytes equal; 42 relocation fields bound to their #115
destinations). A fifth sibling, 0x3c6dac0 (379 B), is not matched (323/327)
and not registered. Partial for each owning component.

| window | bytes | rows | outside relocations | owner (by sole caller) |
|---|---|---|---|---|
| `0x3c6d480..0x3c6d61c` | 412 | 22 B, align 1 (address + 2 bytes) | 380/380 | exchange: caller 0x369901b in 0x3698ee0 (owners.tsv lead, inventory) |
| `0x3c6d620..0x3c6d7a5` | 389 | 40 B, drop may unwind | 337/337 | risk: caller 0x446d87c in 0x446c200 (owners.tsv proved, clearinghouse.rs:1832) |
| `0x3c6d7b0..0x3c6d93a` | 394 | 20 B, align 1 (address set) | 362/362 | risk: caller 0x3bf6560 in registered window 0x3bf6520 |
| `0x3c6d940..0x3c6dabb` | 379 | 104 B holding a Vec | 327/327 | assets: caller 0x4477171 in 0x44770f0 (owners.tsv lead) |

## Observation (binary)
- Each body pre-initialises an empty Vec, calls a Vec::spec_extend instance with the
  source iterator by pointer, moves the Vec, sorts it (insertion sort up to 20 rows, else
  driftsort), calls dedup_by, then builds L1Map::Large (BTreeMap::from_iter) above 64 rows
  or a shrunk VecDeque otherwise; the same tail as batch-26.
- The drop-row bodies drop the pre-move Vec with a different drop_in_place copy
  (0x4530940, 0x4533700) from the one used after the move (0x3d00950, 0x3d06720).

## Reconstruction (probe.rs)
- from_iter calls `vecs::collect_extend(iter)`, a generic helper in another module
  (`let mut v = Vec::new(); v.extend(iter); v`) taking `IntoIterator`. ThinLTO inlines
  it, which yields both the pre-move Vec and the second drop copy. Taking `Iterator` and
  calling `into_iter()` at the call site changes store order (see offline.log).
- Row and source types are stand-ins with the node's sizes. Whether a row's drop can
  unwind matters (0x3c6d620 needs an unwinding drop, 0x3c6d940 a Vec-only drop).
- SrcH's inlined next() keeps spec_extend out of line for the no-drop rows; that is a
  build device, not a claim about the node's iterator.

Build: rustc 1.95.0, edition 2024, rlib, opt-level 3, overflow checks,
codegen-units 16, PIC (see verify.py FLAGS).

## Unknowns
- Real key/value types and the source iterators (16..48 B) are not identified.
- 0x3c6dac0: #115 drops the VecDeque through an out-of-line VecDeque::drop (0x4591000,
  an invoke) while its Vec drop is nounwind; the probe inlines both. Codegen-unit placement
  is the likely cause; next step is the RE-012 cgusim.

## Reproduce
    python3 research/work-items/RE-008-i3928-l1map-extend-from-iter-115/verify.py
    python3 research/work-items/RE-008-i3928-l1map-extend-from-iter-115/verify.py --static
    python3 research/work-items/RE-008-i3928-l1map-extend-from-iter-115/callers.py

offline.log has the outputs: 1,406 byte changes, 42 call or GOT destinations and 5
source edits are all rejected.

## Registry update (2026-12-22)

None of the four rows is registered from this packet any more: while it waited to be pushed,
node115-map-builder22-3c6d480 (RE-001, issue 3906) and node115-foundation-parallel-map-3c6d620,
-3c6d7b0 and -3c6d940 (fp-foundation.json) registered the same extents. The byte comparisons above
stay as evidence; registry credit for those extents belongs to the other windows.
