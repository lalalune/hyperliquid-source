# RE-007 · 3912: rayon bridge helpers of three IndexMap scans (0x3ebf5a0, 0x3ebf870, 0x3ebfb40)

Issue 3912 (found on the action-wire-p03 part list). Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result (from `offline.log`)

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, vendored Rayon 1.10.0 / rayon-core 1.12.1,
indexmap 2.7.1) is `src/node115-risk-deficit-scan` with three added scans and codegen-units 9 for the probe crate.
It compiles four `rayon::iter::plumbing::bridge_producer_consumer::helper` bodies. The census over every node 115
FDE of the same size finds each only at one address. Every relocation binds consistently (`records.json`).

| node 115 function | Bytes | Equal outside relocation fields | Raw-equal | Component | Calls fold / complete / in_worker | Reached from |
| --- | ---: | ---: | ---: | --- | --- | --- |
| 0x3ebf5a0 | 710 | 674/674 | 674/710 | assets | 0x3914040 / 0x35c3610 / 0x3b914c0 | par_extend 0x3d9cb20, L1Map collect 0x3c6d940 |
| 0x3ebf870 | 710 | 674/674 | 674/710 | risk | 0x3914680 / 0x35c3e40 / 0x3b90e10 | par_extend 0x3d9c7d0, L1Map collect 0x3c6dac0 |
| 0x3ebfb40 | 622 | 586/586 | 586/622 | risk | 0x3914f90 / 0x35c3b40 / 0x3b92150 | par_extend 0x3d9e390, L1Map collect 0x3c6d7b0 |

3 registered windows, 2,042 B (0x3ebfb40, 622 B, newly registered in this revision), dependency `vendored-crates` (rayon generics instantiated for first-party
closures), shard `research/byte-windows/i3912-scan-bridge-helpers.json`. Already registered, no credit here: the
third helper of the probe (714 B, `deficits_all` of the source crate) equals 0x3ebf2d0, held by
RE-007-node115-risk-deficit-scan.

## Observations (from the node 115 code)

- The four helpers 0x3ebf2d0, 0x3ebf5a0, 0x3ebf870 and 0x3ebfb40 are one shape. They differ only in the bucket
  stride (0x98, 0x98, 0x70, 0x70 bytes), the size of the collected row (0x30, 0x68, 0x40, 0x14 bytes) and the row
  drop in the cleanup path: a `Vec` of 48-byte or 72-byte plain elements, or an `Option<Vec<16-byte>>` with a niche
  test on the capacity, in each case at row offset 0x18. 0x3ebfb40 collects 20-byte rows of alignment 1 (the
  vector starts with pointer 1 and frees capacity * 20) and has no row drop: a plain 20-byte value, inferred to be
  the user key.
- Ownership. 0x3ebf870: the L1Map collect 0x3c6dac0 is called from 0x3bf2be0, which the owner table proves as risk
  by its location `l1/src/spot_clearinghouse/impl_outcome.rs:555`. 0x3ebf5a0: the L1Map collect 0x3c6d940 is called
  only from 0x44770f0, an assets lead in the owner table by inlined locations; its fold 0x3914040 calls 0x4205370,
  risk by `l1/src/clearinghouse/position_map.rs:274`. It is registered under assets, as the owner table assigns
  the calling function. That attribution follows the caller; it is not a proved source location.
  0x3ebfb40: the L1Map collect 0x3c6d7b0 is called only from 0x3bf6520 (risk in the owner table, registered as
  "Spot clearinghouse empty user cleanup and swap removal"), so it is registered under risk.

## Source and devices

- `scan::rows_all`, `scan::rows2_all` and `scan::users_all` are stand-ins: the closures, the row fields other than the vector and the
  map value type of `rows2_all`, `[u64; 10]` for 0x70-byte buckets, are inventions of the observed sizes. The
  helper bodies only see the bucket stride, the row size and the row drop. The folds 0x3914040, 0x3914680 and 0x3914f90 carry
  the real closures; they are not compared. The closure of `users_all` builds a temporary vector so that its fold
  stays out of line, as in node 115; with a trivial predicate the fold is inlined and the helper grows to 727 B.
- `codegen-units = 9` for the probe crate is a build device. The other counts of the scratch sweep at the end of
  `offline.log` give helper bodies that differ from node 115.

## Replay

```sh
python3 research/work-items/RE-007-i3912-scan-bridge-helpers/check.py --out DIR           must reproduce
python3 research/work-items/RE-007-i3912-scan-bridge-helpers/check.py --out DIR --write   re-register
python3 tools/run_tests.py --only tests/test_i3912_scan_bridge_helpers.py
```
