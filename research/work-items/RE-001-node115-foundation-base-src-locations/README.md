# RE-001 node 115: the 247 base/src panic Location records as foundation data windows (issue 3906)

- Component: `foundation` (`base`, `base/src/*`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 247 `core::panic::Location` records that name a `base/src/` file (33 files,
  142 distinct file/line/column triples; `lu.rs` 84, `lock_id.rs` 21, `u.rs` 18, `slack_alert.rs` 12,
  `l1_map/entry.rs` 11, ...; full list in [target.json](target.json)). A Rust 1.95.0 probe emits one 24-byte record per
  triple, and all 247 #115 records are raw-equal to the probe record with the same triple. They are registered as
  247 data windows (5,928 B, 247 relocation words, first-party `foundation`, no dependency tag) in
  `research/data-windows/foundation-base-src-locations.json`.
- These are the 247 panic Locations that the [foundation data closure](../RE-001-node115-foundation-data-closure/README.md)
  listed as open targets of registered foundation code. This packet registers the records; it does not change the
  closure tables.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `base/src/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: the probe calls a `#[track_caller]` helper `c()` at each line and column, in files at the same
  workspace-relative paths ([probe-src/](probe-src/), crate `base`, nested modules for `l1_map/` and `log/`).
  A track_caller call passes the caller Location, so rustc emits a record for the call site, as its own 24-byte
  `.data.rel.ro` input section with one `R_X86_64_64` to the file name. The helper is needed because two #115 records
  sit 10 columns apart on one line (`liner.rs:17:74` and `:84`, `time.rs:57:44` and `:54`), too close for a
  `Location::caller()` expression.
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality therefore confirms the record layout, the path spelling and the ownership of each record (the
  panic site is `base/src` text, wherever the code was inlined); it says nothing about the source text at those lines.
  105 records repeat a triple because the code that panics there was codegened in several units; each copy is its own
  window and compares to the same probe record.
- Unknown: the file-name strings themselves sit in merged `.rodata` and are not registered here. The functions
  that use these records are not all foundation windows; a record is owned by the file it names.

## Reproduce

```sh
P=research/work-items/RE-001-node115-foundation-base-src-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_foundation_base_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. [offline.log](offline.log) holds
the output of `--scan`, `--build`, `--objects`, `--verify` and `--register` from a fresh build directory. The script is
the storage packet method ([RE-009-i3910-storage-locations](../RE-009-i3910-storage-locations/README.md)) with the
`base/src` prefix, nested modules and the short helper call.
