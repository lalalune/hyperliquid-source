# RE-007 · 3912: rayon bridge helpers of four IndexMap scans, three for_each sweeps and a Vec-of-pairs collect (0x3ebf5a0, 0x3ebf870, 0x3ebfb40, 0x3ec0620, 0x3ec18c0, 0x3ec1a20, 0x3ec0880, 0x3ec10b0)

Issue 3912 (found on the action-wire-p03 part list). Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result (from `offline.log`)

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, vendored Rayon 1.10.0 / rayon-core 1.12.1,
indexmap 2.7.1) is `src/node115-risk-deficit-scan` with four added scans, a module `sweep` of three parallel for_each passes, a module `grades` of two filter_map collects and codegen-units 8 for the probe crate.
It compiles ten `rayon::iter::plumbing::bridge_producer_consumer::helper` bodies. The census over every node 115
FDE of the same size finds each only at one address. Every relocation binds consistently (`records.json`).

| node 115 function | Bytes | Equal outside relocation fields | Raw-equal | Component | Calls fold / complete / in_worker | Reached from |
| --- | ---: | ---: | ---: | --- | --- | --- |
| 0x3ebf5a0 | 710 | 674/674 | 674/710 | assets | 0x3914040 / 0x35c3610 / 0x3b914c0 | par_extend 0x3d9cb20, L1Map collect 0x3c6d940 |
| 0x3ebf870 | 710 | 674/674 | 674/710 | risk | 0x3914680 / 0x35c3e40 / 0x3b90e10 | par_extend 0x3d9c7d0, L1Map collect 0x3c6dac0 |
| 0x3ebfb40 | 622 | 586/586 | 586/622 | risk | 0x3914f90 / 0x35c3b40 / 0x3b92150 | par_extend 0x3d9e390, L1Map collect 0x3c6d7b0 |
| 0x3ec0620 | 600 | 564/564 | 565/600 | foundation | 0x3915260 / 0x35c3710 / 0x3b90ee0 | par_extend 0x3d9d790, L1Map collect 0x3c6e0e0 |
| 0x3ec18c0 | 343 | 315/315 | 315/343 | assets | per-value call 0x3674a40 / - / 0x3b91cb0 | driver 0x44732a0 |
| 0x3ec1a20 | 337 | 309/309 | 309/337 | risk | per-value call 0x3674a40 / - / 0x3b91230 | bridge 0x3ddbb40, risk function 0x3bfa110 |
| 0x3ec0880 | 359 | 331/331 | 331/359 | exchange | per-entry call 0x3cea900 / - / 0x3b90d40 | outer helper 0x29f90f0, exchange function 0x2bdf8f0 |
| 0x3ec10b0 | 657 | 621/621 | 621/657 | exchange | consume 0x3876b80 / 0x35c3840 / 0x3b922f0 | with_producer 0x457da80, par_extend 0x3d9dda0, L1Map collect 0x3c6d480 |

7 registered windows, 3,995 B (0x3ec0880, 359 B, newly registered in this revision; 0x3ebfb40, 0x3ec0620, 0x3ec1a20 and 0x3ec10b0 in the previous one), dependency `vendored-crates` (rayon generics instantiated for first-party
closures), shard `research/byte-windows/i3912-scan-bridge-helpers.json`. Already registered, no credit here: 0x3ec18c0
(343 B) is compared above but registered from source by RE-004-i3908-retention-entry-layouts
(node115-retention-entry-layouts-3ec18c0), so check.py leaves it out of the shard; the
third helper of the probe (714 B, `deficits_all` of the source crate) equals 0x3ebf2d0, held by
RE-007-node115-risk-deficit-scan.

## Observations (from the node 115 code)

- The four helpers 0x3ebf2d0, 0x3ebf5a0, 0x3ebf870 and 0x3ebfb40 are one shape. They differ only in the bucket
  stride (0x98, 0x98, 0x70, 0x70 bytes), the size of the collected row (0x30, 0x68, 0x40, 0x14 bytes) and the row
  drop in the cleanup path: a `Vec` of 48-byte or 72-byte plain elements, or an `Option<Vec<16-byte>>` with a niche
  test on the capacity, in each case at row offset 0x18. 0x3ebfb40 collects 20-byte rows of alignment 1 (the
  vector starts with pointer 1 and frees capacity * 20) and has no row drop: a plain 20-byte value, inferred to be
  the user key. 0x3ec0620 collects 56-byte rows and does not inline the cleanup: it calls the
  LinkedList<Vec<row>> drop 0x4592030 (also called three times from its par_extend 0x3d9d790), whose element drop
  0x3da66a0 shows the row: a 20-byte key and at 0x18 an enum whose niche is the capacity of a Vec of 16-byte
  elements, the other variant holding a BTreeMap (root, height, length at 0x20..0x38).
- Ownership. 0x3ebf870: the L1Map collect 0x3c6dac0 is called from 0x3bf2be0, which the owner table proves as risk
  by its location `l1/src/spot_clearinghouse/impl_outcome.rs:555`. 0x3ebf5a0: the L1Map collect 0x3c6d940 is called
  only from 0x44770f0, an assets lead in the owner table by inlined locations; its fold 0x3914040 calls 0x4205370,
  risk by `l1/src/clearinghouse/position_map.rs:274`. It is registered under assets, as the owner table assigns
  the calling function. That attribution follows the caller; it is not a proved source location.
  0x3ebfb40: the L1Map collect 0x3c6d7b0 is called only from 0x3bf6520 (risk in the owner table, registered as
  "Spot clearinghouse empty user cleanup and swap removal"), so it is registered under risk.
  0x3ec0620: the L1Map collect 0x3c6e0e0 (already registered under foundation as L1Map::from_par_iter with a nested
  map) is called only from 0x3bf6950, a foundation lead in the owner table, so it is registered under foundation.

- The for_each helpers 0x3ec18c0 and 0x3ec1a20 are one shape (IterMutProducer over IndexMap buckets, ForEachConsumer):
  the fold is inlined into a loop that calls 0x3674a40 with the address of a field (bucket + 0x28 or + 0x20, the
  value is at bucket offset 0) and a u32 loaded each time from the closure, which holds it by reference. 0x3674a40
  rebuilds that field: an enum whose niche is the capacity of a Vec of 24-byte elements, the other variant a
  BTreeMap. 0x3ec18c0 is called from 0x44732a0 (assets, registered as "Retain the signed key suffix and dispatch
  parallel per-account retention"), which first does the same update on its own field at +0x2f8 with an inlined
  copy. 0x3ec1a20 is entered through the out-of-line bridge 0x3ddbb40 (risk lead, not compared here), called from
  0x3bfa110, which the owner table proves as risk.

- 0x3ec0880 is the same for_each shape over buckets of 0x98 bytes, but its loop copies the 20-byte key (bucket +0x80)
  to the stack and calls 0x3cea900 (934 B, not compared; owner table: foundation lead by inventory) with the value
  (bucket +0) in rdi, the address of the key copy in rsi and one pointer loaded once from the closure in rdx. Its only
  direct callers are rayon-core job bodies and 0x29f90f0 (525 B, not compared, on vendored-crates part lists), a
  helper over a slice of 0x510-byte elements that runs the inner bridge on the map whose entries pointer and length
  are at element +0x68/+0x70 and passes the element address as the captured pointer. 0x29f90f0 is called from
  0x2bdf8f0 (exchange lead in the owner table, 46,769 B) at 0x2be43dd on a Vec read from +0x7c8/+0x7d0 of its state,
  so 0x3ec0880 is registered under exchange. Which exchange field and which callee semantics are inferences left open.
- 0x3ec10b0 walks a Vec of 16-byte items, (&key, &value) pairs, and calls the out-of-line FilterMapFolder::consume
  0x3876b80 for each. That consume (441 B, not compared) pushes 22-byte rows of alignment 1: the 20-byte key and two
  bytes. Its caller 0x457da80 is rayon vec::IntoIter::with_producer (registered); par_extend 0x3d9dda0 is called from
  the L1Map collect 0x3c6d480, whose only caller 0x3698ee0 is an exchange lead in the owner table, so 0x3ec10b0 is
  registered under exchange. That the pairs come from collecting a std HashMap or BTreeMap (rayon does this for
  both) is an inference.
- Not matched: 0x3ebf010 (689 B) calls the same consume 0x3876b80 for 80-byte entries, passing the key at +0 and
  the value at +0x18 (a slice of (key, value) tuples mapped to references, as an L1Map holds them). The module
  `grades` builds it from `entries.par_iter().map(..)` with the same closure; the nearest probe helper is 673 B with
  538 bytes differing ("near miss" lines in `offline.log`): the probe keeps the folder in registers and duplicates
  the empty-producer exit, where node 115 passes the folder through the stack. The pipeline stays in the probe
  because the consume then has two callers, as in node 115.

## Source and devices

- `scan::rows_all`, `scan::rows2_all`, `scan::users_all` and `scan::rows3_all` are stand-ins, as are the value types and `retain_since` of module `sweep` and the closure, `grade` and `Ctx` of module `grades`: the closures, the row fields other than the vector and the
  map value type of `rows2_all`, `[u64; 10]` for 0x70-byte buckets, are inventions of the observed sizes. The
  helper bodies only see the bucket stride, the row size and the row drop. The folds 0x3914040, 0x3914680, 0x3914f90 and 0x3915260 carry
  the real closures; they are not compared. The closure of `users_all` builds a temporary vector so that its fold
  stays out of line, as in node 115; with a trivial predicate the fold was inlined into the helper (unlogged scratch observation).
- `codegen-units = 8` for the probe crate is a build device. With four scans the first revision needed 9; adding
  `rows3_all` moved the unit split, and in the second sweep at the end of `offline.log` only 8 reproduces the five
  scan helpers (all other counts tried give none). The `sweep` module was added after that sweep, at 8, and all
  seven helpers still match (`offline.log`). The third pass `mark_keyed` (for 0x3ec0880) was added at 8 as well and all
  eight helpers match (last section of `offline.log`); the codegen-unit sweep was not repeated for it. A nested stand-in
  (outer Vec of 0x510-byte elements, to build 0x29f90f0 too) moved the unit split: 0x3ec0620 came out 674 B and the
  outer helper 438 B against 525 (unlogged scratch observation), so the flat pass is kept. A probe with only module `sweep` (no state crate, no scans) inlined the
  thread-local access into the helpers (unlogged scratch observation). The first sweep, for the first revision, is kept below it.

## Replay

```sh
python3 research/work-items/RE-007-i3912-scan-bridge-helpers/check.py --out DIR           must reproduce
python3 research/work-items/RE-007-i3912-scan-bridge-helpers/check.py --out DIR --write   re-register
python3 tools/run_tests.py --only tests/test_i3912_scan_bridge_helpers.py
```
