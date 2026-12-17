# RE-006 node 115: level priority range helpers (2 windows raw-equal, `range` 0x4dce580 partial)

- Component: `orderbook` (RE-006). Status: 2 new raw-equal windows (780 B) registered; the caller
  `0x4dce580` is localized only (no bytes). No gate change.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: the ring-append twins (`RE-006-node115-book-ring-append`) call `0x4dce580` (554 B), one of
  the three callees that `RE-006-node115-level-map-l1map` left unidentified. What is it?

## Reproduce

```bash
python3 research/work-items/RE-006-node115-priority-range/probe.py           # static, uses bodies.bin
python3 research/work-items/RE-006-node115-priority-range/probe.py --build   # cargo +1.95.0, rebuilds crate/
python3 research/work-items/RE-006-node115-priority-range/register.py        # from repo root, idempotent
python3 -m unittest tests.test_priority_range_115 -v
(cd research/work-items/RE-006-node115-priority-range && sha256sum -c MANIFEST.sha256)
```

`crate/` (MIT) is the cargo setup of `RE-006-node115-level-map-l1map/variant` (rustc 1.95.0,
`lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0, pinned `Cargo.lock`) with two
changes: `PriorityKey.priority` is `std::cmp::Reverse<u32>` (was `u32`), and `mymap.rs` gets a
clean-room `L1Map::range((Bound<K>, Bound<K>)) -> Range { Empty, Small(vec_deque::Iter), Large(btree_map::Range) }`
appended. `probe.py --build` keeps, per target, the post-ThinLTO probe body that is raw-equal or else has
the fewest structural diff lines, and writes `bodies.bin`, `records.json` and `windows.json`
(raw-equal bodies with no object relocations only). Diff modes as in the level-map packet. Raw output:
`offline.log`.

## Observations (records.json, offline.log)

| Target | Size | Probe body | Size | Result |
| --- | ---: | --- | ---: | --- |
| `0x57f2e20` | 390 | `VecDeque<(PriorityKey, usize)>::partition_point(\|(k, _)\| k <= key)` | 390 | raw-equal, 0 relocations, registered |
| `0x57f30a0` | 390 | `VecDeque<(PriorityKey, usize)>::partition_point(\|(k, _)\| k < key)` | 390 | raw-equal, 0 relocations, registered |
| `0x4dce580` | 554 | `L1Map<PriorityKey, usize>::range` | 489 | 90 structural / 130 exact diff lines, not registered |

- Before this packet neither helper extent was in `research/byte-windows.json` (`offline.log` shows the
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

## Inferences

- The level priority map key orders by priority descending, then by order id ascending.
- `0x4dce580` is an `L1Map::range` over that map. The control flow matches the probe; the remaining
  diff is layout and block order (not yet analysed).

## Unknowns

- The exact `range` source (bound check form, enum declaration, `Range` iterator type).
- The other ring-append callees `0x4e188f0` (431 B) and `0x4dbe910` (1,215 B).
