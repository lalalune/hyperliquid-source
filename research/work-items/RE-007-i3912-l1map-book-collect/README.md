# RE-007 · 3912: rayon collect helper and fold of an L1Map (key, BTreeMap) collect and a keyed count helper (0x3ec1350, 0x37131a0, 0x3ebdf70)

Issue 3912 (all three functions are on the action-wire-p03 part list). Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result (from `offline.log`)

The probe in `probe/` is the probe of RE-001-i3912-l1map-par-dedup (rustc 1.95.0, ThinLTO, jemalloc, overflow
checks, vendored Rayon 1.10.0) with two added functions, `collect_books` and `count_for`, and codegen-units 15. With every relocation
binding consistently (`records.json`):

| node 115 function | Bytes | Equal outside relocation fields | Raw-equal | Component | Role |
| --- | ---: | ---: | ---: | --- | --- |
| 0x3ec1350 | 585 | 541/541 | 543/585 | risk | bridge_producer_consumer::helper (Map over a slice of 8-byte items, CollectConsumer) |
| 0x37131a0 | 344 | 304/304 | 306/344 | risk | MapFolder<CollectResult>::consume_iter of the same pipeline |
| 0x3ebdf70 | 517 | 485/485 | 485/517 | exchange | bridge_producer_consumer::helper of a filtered count (fold inlined) |

3 registered windows, 1,446 B (0x3ebdf70, 517 B, newly registered in this revision; 0x3ec1350 and 0x37131a0 in the first), dependency `vendored-crates` (rayon generics instantiated for a
first-party closure), shard `research/byte-windows/i3912-l1map-book-collect.json`.

## Observations (from the node 115 code)

- 0x3ec1350 splits a producer of 8-byte items (pointer r9, length r14) and a consumer of three words (the map closure
  reference and the collect target pointer and length). Its sequential arm calls the fold 0x37131a0 with a fresh
  CollectResult; the split arm joins through 0x3b91590 (rayon-core in_worker, registered) and reduces with 0x3657e80
  (CollectReducer::reduce, registered).
- 0x37131a0 calls 0x44dcd90 (481 B, not compared) for every item with the output slot, the address of the closure
  reference inside the Map iterator and the item, stops when the byte at output +8 is 2 (the None niche of the
  40-byte row) and panics with "too many values pushed to consumer" when the target is full. Its cleanup drops the
  written rows (0x36d87a0) and the BTreeMap of a pending row at +0x10 (0x392ffe0).
- 0x44dcd90 reads the item as a reference to a 16-byte key (u64 at 0, a byte at 8), branches on a byte at +0xe0 of the
  state the closure captures, either running the L1Map collect 0x3c6dc40 and turning its result into a BTreeMap or
  building one from the state at +0xb0, and returns (key, value) with a 24-byte value that owns memory and has no
  niche (a BTreeMap is the type of that shape; inference).
- 0x3ebdf70 counts 0xa0-byte rows: for each it copies a captured 20-byte key, skips rows whose tag byte at +0x78 is 0
  and compares 20 bytes at +0x79, then adds 1 with an overflow check (`cmp rax,-1; je` to a panic at the end). The
  consumer is three words, copied whole to the split arm, with the filter closure at +8; the join goes through
  0x3b91150 (rayon-core in_worker). It is reached from the bridge callback 0x3ddbac0 (113 B, registered), which has 12
  direct callers, mostly exchange in the owner table, 0x55dad50 proved exchange; registered under exchange.
- Chain to the owner: 0x3ec1350 is called by 0x4301b30 (collect_with_consumer), which is reached only by a tail jump
  from par_extend 0x3d9c4b0, called only from the L1Map collect 0x3c6d620, whose only caller is 0x446c200 (proved risk
  in the owner table). The windows are registered under risk. Which risk structure is collected is not established.

## Source and devices

- `collect_books`, `Key = (u64, bool)`, `Book` and the value `BTreeMap<u64, u64>` are stand-ins of the observed
  sizes. The helper only sees the item size, the row size and drop and the out-of-line fold; the fold also sees the
  out-of-line closure shim, the niche byte and the value drop.
- Build devices found by trial in scratch builds (unlogged scratch observations): with a small closure the shim was
  inlined into the fold (fold 467 B and 538 B); with a two-branch closure the shim stayed out of line but the fold
  kept the iterator in registers (343 B), as if the shim were imported into the fold's unit; with the larger closure
  of the probe (split_off and re-insertion added) the fold keeps the iterator in memory as node 115 does (344 B). The
  captured slice `skip` gives the 40-byte Map iterator of node 115; it does not change the two compared bodies.
- `count_for` is `rows.par_iter().map(|r| &r.who).filter(..).count()`. The map stage gives the three-word consumer
  with the filter at +8 (map, filter, count's map, sum). Scratch trials (unlogged): `filter(..).map(..).count()` at
  16, 12 and 20 units gave 517 B with the filter at +0x10; map then filter at 16 kept the fold out of line (467 B) and
  at 20 gave 511 B with an `inc; jne` overflow check. A sweep of map then filter over 1 to 23 units (scratch) gave
  122 of 122 equal instructions at 15, 18 and 22 only, and at 15 the two collect bodies still match; the probe uses 15.
- Not matched: the probe's L1Map from_par_iter for this row type is 389 B like 0x3c6d620 but differs (43 of 86
  instructions equal in a scratch diff); 0x4301b30, 0x3d9c4b0 and 0x44dcd90 are not compared here.

## Replay

```sh
python3 research/work-items/RE-007-i3912-l1map-book-collect/check.py --out DIR           must reproduce
python3 research/work-items/RE-007-i3912-l1map-book-collect/check.py --out DIR --write   re-register
python3 tools/run_tests.py --only tests/test_i3912_l1map_book_collect.py
```
