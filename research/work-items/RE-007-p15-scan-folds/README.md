# RE-007 / p15: rayon fold_with bodies of three IndexMap scans (0x3914680, 0x3914b40, 0x3915260)

Issue 11389 (vendored-crates part p15). Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result (from `offline.log`)

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, vendored Rayon 1.10.0 / rayon-core 1.12.1,
indexmap 2.7.1, codegen-units 8 for the probe crate) is the probe of
[RE-007-i3912-scan-bridge-helpers](../RE-007-i3912-scan-bridge-helpers/README.md) with changed and added stand-in
scans. The census over every node 115 FDE of the same size finds each compiled body only at one address, and every
relocation binds consistently (`records.json`).

| node 115 function | Bytes | Equal outside relocation fields | Raw-equal | Component | Calls (closure) | Called from |
| --- | ---: | ---: | ---: | --- | --- | --- |
| 0x3914680 | 504 | 472/472 | 472/504 | risk | 0x38da9e0 | bridge helper 0x3ebf870 (registered, risk) |
| 0x3914b40 | 663 | 647/647 | 648/663 | assets | inlined; 0x45584b0 | bridge helper 0x3ebd5a0 (not registered) |
| 0x3915260 | 498 | 462/462 | 462/498 | assets | 0x38d9ee0 | bridge helper 0x3ec0620 (not registered) |

3 newly registered windows, 1,665 B, dependency `vendored-crates` (rayon generics instantiated for first-party
closures), shard `research/byte-windows/deps-scan-folds-p15.json`. The deficit fold of the probe (595 B) equals
0x3914420, already registered by RE-007-node115-risk-deficit-scan; no credit here.

## Observations (node 115 code)

- Both folds walk 0x70-byte IndexMap buckets (value at +0, 20-byte user key at +0x58) and call the closure out of
  line as `f(out, *F.0, &bucket.key, &bucket.value)`: the folder word at +0x18 points to the filter_map closure,
  whose single captured word is passed in rsi.
- 0x3914680: the result is `Option<Row>` of 64 bytes, None when the word at +0x18 is 0x8000000000000001, so the row
  has an `Option<Vec<16-byte>>` at 0x18 (the cleanup frees cap * 16 bytes). Rows are pushed into the ListVecFolder
  Vec, growth through the GOT slot of RawVec::grow_one (0x43bbb80 behind it).
- 0x3915260: 56-byte rows; the row drop 0x36d0040 (registered as "drop_in_place for L1Map tuple") tests the word at
  +0x18 for i64::MIN and otherwise frees cap * 16 bytes, so the row is (User, L1Map<K, V>) with 16-byte entries.
- 0x3914b40 inlines its closure. It reads three references through the captured word: a user that is skipped
  (20-byte SSE compare against the bucket key), a u64 key that is looked up in the L1Map<u64, 24-byte value> at
  bucket +0 (ring: VecDeque::binary_search_by 0x45584b0 out of line, registered foundation window; tree: inline
  search over u64 keys, len at +0x16a, edges at +0x170, values at +0x48 with a 24-byte stride), and a word stored in
  the row. The row is kept only when the first word of the value is nonzero; 40-byte rows (user, captured word,
  value word). Like the deficit fold, a 20-byte copy of the user goes to the stack first, which the source form
  `let entry = (*user, m); find(&entry.0, entry.1)` reproduces; comparing `*user == *me` gives the single-level
  capture of the user.
- Ownership: 0x3914b40 is reached through helper 0x3ebd5a0 from par_extend 0x3d9d170, called only from the L1Map
  collect 0x3c6ddd0, an assets lead in the owner table (callers-first-party), so it is registered under assets.
  0x38d9ee0 is proved assets by its own location l1/src/spot_meta.rs:1206 (owner table), so 0x3915260
  is registered under assets. 0x3914680 follows its registered helper 0x3ebf870 (risk, by the caller chain in
  RE-007-i3912-scan-bridge-helpers); its closure 0x38da9e0 is an assets lead by inlined locations, so that
  attribution is an inference.

## Source and devices

- `row2` / `row4` and the row and map value types are stand-ins of the observed sizes; the bodies of the closures
  (0x38da9e0, 0x38d9ee0) are not compared.
- The row types and a `Vec::push` user of each live in the upstream `state` crate, so the fold calls grow_one
  through the GOT as node 115 does (the same device as RE-007-node115-risk-rank-scan). Without it the 0x3914680
  fold is 503 B with a direct call (scratch build).
- `codegen-units = 8` for the probe crate is a build device; with the added scans, 9, 10 to 14 and 16 inline every
  fold into its helper (sweep in `offline.log`).
- `rows_all` and `rows5_all` are failed attempts at 0x3914040 and 0x3914880 (negative results in `offline.log`);
  they stay in the probe because the matched bodies were built with them.

## Not matched (next steps)

- 0x3914040 (980 B; closure: flag or BTreeSet<User>::contains, then the out-of-line call 0x4205370): 883 B.
- 0x3914880 (701 B; closure: L1Map::iter().map(..) collected by the out-of-line 0x3db6290 into
  Option<Vec<72-byte>>): 737 B.

## Replay

```sh
python3 research/work-items/RE-007-p15-scan-folds/check.py --out DIR           must reproduce
python3 research/work-items/RE-007-p15-scan-folds/check.py --out DIR --write   re-register
python3 tools/run_tests.py --only tests/test_p15_scan_folds_115.py
```
