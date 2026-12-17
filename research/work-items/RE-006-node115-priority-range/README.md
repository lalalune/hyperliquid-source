# RE-006 node 115: level priority range helpers and iterator (3 windows matched, `range` 0x4dce580 partial)

- Component: `orderbook` (RE-006). Status: 3 new windows registered (1,211 B): 2 raw-equal
  (780 B) and 1 relocation-qualified (431 B, 4 relocations). The caller `0x4dce580` is localized only
  (no bytes). No gate change.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: the ring-append twins (`RE-006-node115-book-ring-append`) call `0x4dce580` (554 B) and `0x4e188f0`
  (431 B), two of the three callees that `RE-006-node115-level-map-l1map` left unidentified. What are they?

## Reproduce

```bash
python3 research/work-items/RE-006-node115-priority-range/probe.py           # static, uses bodies.bin
python3 research/work-items/RE-006-node115-priority-range/probe.py --build   # cargo +1.95.0, rebuilds crate/
python3 research/work-items/RE-006-node115-priority-range/probe.py --diff 0x4dce580   # structural diff
python3 research/work-items/RE-006-node115-priority-range/register.py        # from repo root, idempotent
python3 -m unittest tests.test_priority_range_115 -v
(cd research/work-items/RE-006-node115-priority-range && sha256sum -c MANIFEST.sha256)
```

`crate/` (MIT) is the cargo setup of `RE-006-node115-level-map-l1map/variant` (rustc 1.95.0,
`lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0, pinned `Cargo.lock`) with two
changes: `PriorityKey.priority` is `std::cmp::Reverse<u32>` (was `u32`), and `mymap.rs` gets a
clean-room `L1Map::range<R: RangeBounds<K>>(&self, R) -> Range { Empty, Small(vec_deque::Iter), Large(btree_map::Range) }`
(called with `R = (Bound<K>, Bound<K>)`; the reversed-range test matches `(start_bound(), end_bound())`
with an `(Excluded, Excluded) => s >= e` arm, then one arm listing the three other bounded pairs `=> s > e`)
and `impl Iterator for Range` (`next` forwards to the inner iterator, `Empty` yields `None`) appended. `probe.py --build` keeps, per target, the post-ThinLTO probe body that is raw-equal or else has
the fewest structural diff lines, and writes `bodies.bin`, `records.json` and `windows.json`.
A window is written for a raw-equal body with no object relocations, or for an exact-extent body that
`tools/byte_progress.py` `compare` accepts as relocation-qualified (via the ws-thinlto `census.qualify`
gate: PC32/PLT32/GOTPCREL kinds only, at least 48 unmasked bytes); its relocation list is stored in
`windows.json` and referenced by pointer. Diff modes as in the level-map packet. Raw output:
`offline.log`.

## Observations (records.json, offline.log)

| Target | Size | Probe body | Size | Result |
| --- | ---: | --- | ---: | --- |
| `0x57f2e20` | 390 | `VecDeque<(PriorityKey, usize)>::partition_point(\|(k, _)\| k <= key)` | 390 | raw-equal, 0 relocations, registered |
| `0x57f30a0` | 390 | `VecDeque<(PriorityKey, usize)>::partition_point(\|(k, _)\| k < key)` | 390 | raw-equal, 0 relocations, registered |
| `0x4e188f0` | 431 | `<Range<PriorityKey, usize> as Iterator>::next` | 431 | relocation-qualified, 16 bytes differ only inside 4 relocation fields (2 PC32 panic locations, 2 GOTPCREL panic calls), registered |
| `0x4dce580` | 554 | `L1Map<PriorityKey, usize>::range` | 582 | 39 structural / 49 exact diff lines, not registered |

- Before this packet none of the three matched extents was in `research/byte-windows.json` (`offline.log` shows the
  overlap query over the index and every shard). `register.py` refuses any overlap.
- The helpers are the std `VecDeque::partition_point` (back slice tested first, then a binary search
  over 24-byte rows). Their key compare reads the `u32` at row `+8` first with the order reversed, then
  the `u64` at `+0` ascending; with `priority: u32` the probe helpers do not match (`offline.log`), with
  `priority: Reverse<u32>` they are raw-equal.
- `0x4dce580` takes `(out, &L1Map, &(Bound, Bound))` (24-byte `Bound` with tag 0/1/2 =
  Included/Excluded/Unbounded). It first returns tag 0 for a reversed range (`start > end`, or
  `start >= end` when both ends are excluded); for the small form it calls `0x57f30a0` for an included
  start or excluded end and `0x57f2e20` for an excluded start or included end, returns tag 0 when
  `end < start`, panics past the length, and returns tag 1 with the four `vec_deque::Iter` words; for
  the tree form (`cap == i64::MIN` niche) it returns tag 2, calling the registered btree range search
  `0x4d3a440` when the root is non-null.
- `0x4e188f0` returns `None` for tag 0, steps the `vec_deque::Iter` for tag 1 (swapping in the second
  slice when the first is exhausted, returning `(&row.0, &row.1)` = `(row, row + 0x10)`), and steps the
  std btree leaf-edge range for tag 2 (leaf keys 16 B, values at `+0xb8`, edges at `+0x118`).
- Probe history in `offline.log`: `range` was 90 structural lines off with a non-generic
  `range((Bound<K>, Bound<K>))` matching the tuple fields, 72 after adding the `Iterator` impl, and
  39 with the generic `RangeBounds` form above. The remaining diff (`probe.py --diff 0x4dce580`):
  the probe builds the tree-form `btree_map::Range` in a stack temporary and copies six words
  (frame `0x68` vs `0x38`), where the target writes the empty-tree words and the `range_search`
  result in place; the reversed-range test has a different block order; and the tag-1 store comes
  after the iterator words instead of before them.

## Inferences

- The level priority map key orders by priority descending, then by order id ascending.
- `0x4dce580` is an `L1Map::range` over that map. The control flow matches the probe; the remaining
  diff is layout and block order (not yet analysed).

## Unknowns

- The exact `range` source (bound check form, enum declaration, `Range` iterator type).
- The remaining level-map callee `0x4dbe910` (1,215 B) is unidentified.
