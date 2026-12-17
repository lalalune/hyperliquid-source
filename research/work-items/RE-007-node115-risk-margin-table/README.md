# RE-007: node #115 margin-table flat-range bound searches (2 windows, raw-equal)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Crate: [`src/node115-risk-margin-table`](../../../src/node115-risk-margin-table/).

## Result (from `offline.log`)

| Window | FDE extent | Built | Status |
| --- | --- | --- | --- |
| `0x4550ee0` `VecDeque::partition_point(\|(k, _)\| k <= key)` | 228 B | 228 B | raw-equal |
| `0x45510d0` `VecDeque::partition_point(\|(k, _)\| k < key)` | 226 B | 226 B | raw-equal |

2/2 complete FDEs, 454 target bytes, 454 raw-equal bytes, no relocations,
4 negative controls rejected (one flipped built byte and a one-byte-shifted
target window per record), and `verify.py --rebuild` reproduces the committed
`bodies.bin` exactly. Both windows were unregistered before this packet
(`register.py` refuses overlaps).

These are rustc 1.95.0 `alloc` code (`VecDeque::partition_point`)
monomorphised over closures of the reconstructed margin-table code, so they
are registered with `component: risk` and `dependency: rust-alloc`, following
the existing `l1-shared`/`assets` precedent. They count in the rust-alloc
dependency table, not in the first-party risk denominator.

## Observations

- `attribution.py`: each window has exactly two direct callers, both inside
  `0x3cd80d0` (the margin-table range, 450 B FDE, not registered by this
  packet). `0x3cd80d0` has 9 direct call sites, including the registered risk
  windows `0x38b5300` and `0x38b54b0`, and the four `margin_table.rs:145`
  lookups `0x37c0890`, `0x37c0bf0`, `0x37c0de0` and `0x37c1b60`. The lookup
  at `0x37c0890` passes Location `l1/src/clearinghouse/margin_table.rs:145:105`
  to its unwrap failure.
- `0x3cd80d0` (read from its disassembly): bounds arrive by pointer as a
  `(Bound<u64>, Bound<u64>)` pair. An Excluded start bound calls `0x4550ee0`
  (count of keys `<=`), an Included start bound calls `0x45510d0` (count of
  keys `<`). For the end bound it is the other way round. Unbounded uses 0 /
  the deque length. Both helpers receive `&VecDeque` and a pointer to the key
  inside the bounds pair, which is why the crate passes `Bound<&K>` keys
  (`RangeBounds::start_bound`/`end_bound`).
- The flat form is a `VecDeque<(u64, 32-byte row)>` (40-byte rows). The
  helpers first test the head of the second (wrapped) slice and then
  binary-search one slice, which is std's `VecDeque::partition_point` shape.

## Inferences and unknowns

- Calling the helpers "count below/through" and the row value "tier" are
  descriptive placeholders, not recovered names.
- The crate also contains `SmallMap::range`, the lookup and the comparison
  shape seen at `0x38b5600`. Their bytes are **not** claimed. `0x3cd80d0`, the
  four 481-byte lookups and `0x38b5600` remain unmatched and unregistered;
  this packet only localises their source shape.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-margin-table/verify.py            # committed bodies
python3 research/work-items/RE-007-node115-risk-margin-table/verify.py --rebuild  # needs rustc 1.95.0
python3 research/work-items/RE-007-node115-risk-margin-table/attribution.py
python3 -m unittest tests/test_risk_margin_table_115.py
```

The build uses ThinLTO, the default codegen units, tikv-jemallocator as the
global allocator, `-C save-temps` (to read the post-ThinLTO codegen-unit
objects) and `-C symbol-mangling-version=v0` (so the two instantiations are
told apart by their closure paths). Nothing here runs the captured node.

## Offline dependencies (#3929 RR-03)

The crate's `[patch.crates-io]` table points all 15 locked packages at trees
already vendored under `src/`. No version changed; `Cargo.lock` went from 15
registry sources to 0. With an empty `CARGO_HOME`, `verify.py --rebuild` still
reproduces `bodies.bin` byte for byte (last entry of `offline.log`).
