# RE-007: node 115 deficit rows collector 0x3c6df60 (L1Map::from_par_iter) and its three callees (relocation-qualified)

- Component ID: risk (task RE-007, acceptance issue 3916). Owners of the windows follow the
  reviewed RE-001 owner convention, so most of them are not first-party risk credit:
  0x3c6df60 foundation (first-party generic `L1Map`, like the registered sibling 0x3c6e0e0),
  0x3d9b560 foundation / rust-alloc, 0x3cf8840 foundation / rust-core, 0x3d9bdf0 risk /
  vendored-crates (rayon).
- Target: Linux x86-64 hl-node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim status: observation (byte comparison of four complete FDEs, all masked fields resolved to
  registered windows, GOT slots or the import stub). The source names and the `Account` padding
  are inferences, see below.
- Windows (complete .eh_frame FDEs; register.py refuses overlaps): newly registered
  0x3c6df60..0x3c6e0df (383 B), 0x3d9bdf0..0x3d9c14e (862 B) and 0x3cf8840..0x3cf8969 (297 B),
  1,542 B. 0x3d9b560..0x3d9b72d (461 B) is compared here too but was registered on main first by
  RE-001-i3912-l1map-par-dedup (window node115-i3912-l1map-par-dedup-3d9b560); its record carries
  `registered_by` and register.py skips it, so this packet adds no credit for it.
- Crate: [src/node115-risk-deficit-rows](../../../src/node115-risk-deficit-rows/) (MIT). The
  `rows` library crate holds the L1Map model and the all-accounts deficit scan; the `state` crate
  of [src/node115-risk-deficit-scan](../../../src/node115-risk-deficit-scan/) is reused unchanged by
  path. rustc 1.95.0, indexmap 2.7.1 (rayon), rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator
  0.6.0 from the existing vendored patch table (no download), ThinLTO, 8 codegen units for `rows`,
  13 for the recon binary, 256 for every dependency, -C save-temps, v0 mangling.

This closes the question the round-2 packet left open: what 0x3c6df60, the only caller of the
deficit-scan `par_extend`, builds from the rows. It is the node's `L1Map` collected in parallel,
keyed by user, valued by that user's `Vec<Deficit>`.

## Result (verify.py --report, offline.log)

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x3c6df60 | `L1Map<User, Vec<Deficit>>::from_par_iter` | 383 | 338 | 13 (52 B) | 0 |
| 0x3d9bdf0 | rayon `Vec<(User, Vec<Deficit>)>::par_extend(FilterMap<ParIter<User, Account>, F>)` | 862 | 803 | 16 (64 B) | 0 |
| 0x3d9b560 | alloc `Vec<(User, Vec<Deficit>)>::dedup_by` (L1Map closure) | 461 | 453 | 2 (8 B) | 0 |
| 0x3cf8840 | `drop_in_place::<VecDeque<(User, Vec<Deficit>)>>` | 297 | 285 | 3 (12 B) | 0 |
| total | | 2003 | 1879 | 34 | 0 |

Masked fields of 0x3c6df60 resolve to: par_extend 0x3d9bdf0 and dedup 0x3d9b560 (this packet),
`BTreeMap::from_iter` 0x388d9c0, `VecDeque::shrink_to` 0x4566240 and `insertion_sort_shift_left`
0x436cfe0 (registered foundation windows), driftsort_main through GOT 0x64e90a0, the landing-pad
drops 0x3cf8840 (this packet), 0x3cf37b0 and 0x452dac0 (registered rust-core windows),
`_Unwind_Resume` 0x63f0a50 and `panic_in_cleanup` through GOT 0x64df4c0. par_extend 0x3d9bdf0 calls
the registered deficit-scan helper 0x3ebf2d0, the WORKER_THREAD_STATE accessor 0x5bbd780,
`global_registry` (GOT 0x64e4e70), `do_reserve_and_handle` 0x43bd910, `LinkedList::drop` 0x45921c0,
drop glue 0x3d85e60, memcpy and sdallocx through the GOT, and one data field 0x647a740, a
Location decoding to core/src/iter/traits/accum.rs:204:1 (the checked `sum` of the list lengths).
verify.py requires every masked symbol to select one address and rejects, per window, a flipped
non-relocation byte, a one-byte-shifted target window and the unmasked compare, plus the 8
expected call targets (20 controls). `verify.py --rebuild` reproduces bodies.bin and records.json.

## Observations (binary)

- callers.py (from the rank-collect packet): 0x3c6df60 has one rel32 caller, 0x4479be8 in the
  account selector 0x4479a20 (registered assets window, RE-004-account-selector-115). 0x3d9bdf0,
  0x3d9b560, 0x388d9c0 and 0x3cf8840 are each called only from 0x3c6df60. 0x4566240 has a second
  caller, the asset-row builder 0x3cc5ab0.
- 0x3c6df60 takes the 24-byte parallel iterator by pointer (the selector passes the IndexMap entry
  pair at owner +0x68/+0x70 and a context reference), seeds an empty Vec {0, 8, 0}, calls
  par_extend, then sorts: fewer than 2 rows skip, 2..20 rows take `insertion_sort_shift_left(v, 1)`,
  more take driftsort through the GOT. The comparator is memcmp of the 20-byte user (0x436d07b,
  `mov edx,0x14`). After dedup it re-reads the length (0x3c6dfe4) and compares it with 0x40.
- At most 64 rows: {cap, ptr, head 0, len}, `VecDeque::shrink_to(&d, 0)`, 32 bytes copied to the
  result. More: a `vec::IntoIter` {buf, ptr, cap, end = ptr + len*0x30} goes to `BTreeMap::from_iter`
  writing result +8, and the first word becomes 0x8000000000000000 (the ring's capacity niche).
- 0x3d9b560 compares neighbouring 0x30-byte rows as 16 + 4 bytes, swaps them on equality and frees
  the earlier row's `Vec<Deficit>` (sdallocx of cap*0x30): the later row of a user survives.

## Model and tests

`rows/lib.rs` uses the same `L1Map` shape as RE-001-i3912-l1map-par-dedup and
RE-001-parallel-nested-3c6e0e0 (`Small(VecDeque<(K, V)>)` / `Large(BTreeMap<K, V>)`,
`FromParallelIterator` with an inline `pack`). Its unit tests (`cargo +1.95.0 test --offline
--locked -p rows`, 5 passed, offline.log) pin what the bytes show: the 32-byte layout with the
i64::MIN tag, ring capacity shrunk to the row count, rows sorted by user with the last row per
user kept, the 64-row threshold applied after dedup (65 rows of 64 users stay a ring), the
driftsort path above 20 rows, and the empty ring. tests/test_risk_deficit_rows_115.py runs
verify.py and, when the locked sources are present, the rebuild.

Selection log (experiments.py, offline.log): with 8 or 16 codegen units for `rows` all four
windows qualify. With 1 unit the collector inlines everything (4322 B); with 4 units the collector
is 377 B and par_extend 865 B; with 256 units par_extend is 865 B. A first attempt with the
collector in the 13-unit recon crate inlined the dedup (828 B) or, without `FromParallelIterator`,
`BTreeMap::from_iter` (710 B); those builds were transient and are not retained.

## Inferences and unknowns

- The key and value types are fixed by the callees: a 20-byte memcmp key and a value freed as a
  Vec of 0x30-byte elements, which is the registered `UserState::margin_deficits` (0x3beb390) row
  type of the deficit scan. The names `L1Map`, `Small`, `Large` follow the earlier packets.
- `Account` is the 0x78-byte stand-in of the deficit-scan packet (padding contents unknown).
- What the selector does with the map (it is drained through a flattening iterator, 0x451e9b0) and
  the risk decision that consumes the deficits are not covered here.

## Reproduce

```sh
p=research/work-items/RE-007-node115-risk-deficit-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --report
python3 "$p/verify.py" --rebuild
python3 "$p/experiments.py" 1,4,8,16,256
(cd src/node115-risk-deficit-rows && cargo +1.95.0 test -q --offline --locked -p rows)
python3 -m pytest -q tests/test_risk_deficit_rows_115.py
python3 "$p/register.py"
```

Nothing here runs the captured node.
