# RE-010: L1Map::from_iter over 224-byte rows (0x2cfcad0, 0x2cfd920)

Component exchange (issue 3919, part p01); windows credited to `foundation`, which owns the generic
`L1Map` (`base/src/l1_map`, see RE-001-node115-base-l1map-from-iter). Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static comparison only.

## Result

`probe.rs` compiles (rustc 1.95.0 rlib, opt-level 3, 16 codegen units, overflow checks) to one 346-byte
`L1Map::from_iter` that equals both complete #115 FDEs below once its 11 relocation fields are placed at
the destinations decoded from #115. CFI and LSDA are equal. Both windows are newly registered.

| Address | Bytes | Caller (call site) | Raw-equal bytes before placing |
|---|---:|---|---:|
| 0x2cfcad0 | 346 | 0x2399cf0 (0x2399db4) | 304 |
| 0x2cfd920 | 346 | 0x2399bb0 (0x2399c74) | 304 |

`offline.log` holds the run. A masked scan of every 346-byte FDE in #115 finds only these two
(the scan is run by tests/test_foundation_l1map_row224_collect_115.py).

## Observations

- The two functions differ from the registered 208-byte instance 0x3bcbc80
  (RE-008-staking-row208-3bcbc80) only in the row stride (`imul rdx,rdx,0xe0` instead of `0xd0`) and in
  call destinations. Changing the probe row from 208 to 224 bytes (`tail: [u64; 13]`) is the only source
  change; census.py checks that the 208-byte build differs at exactly that byte (offset 131).
- Callees: 0x2cfcad0 collects with 0x23562a0 and builds the tree with 0x23ac770; 0x2cfd920 uses 0x236a780
  and 0x23a26f0. Both share dedup 0x2319400, shrink 0x24d0c60, insertion sort 0x26c8a00 and Vec drop
  0x2de0120, and call driftsort through different GOT slots (0x64e8018, 0x64e8060).

## Inferences and unknowns

- The row and iterator types in probe.rs are layout representatives (a filtered ring/tree iterator, a
  u64 key and a 216-byte value). The node key and value types are not established; the callees are not
  compared here.
- The relocation destinations were decoded from #115; no linked build is claimed.

## Reproduce

    python3 research/work-items/RE-010-node115-l1map-row224-collect/census.py
