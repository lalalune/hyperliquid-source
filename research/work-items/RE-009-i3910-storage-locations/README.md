# RE-009 node 115: the 28 db/src panic Location records as data windows (issue 3910)

- Component: `storage` (`db/*`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 28 `core::panic::Location` records that name a `db/src` file
  (block_reader.rs 3, db_home.rs 13, db_hub.rs 7, owned_db_home.rs 3, rocks_db.rs 2), the same 28 the
  [db closure](../RE-009-node115-storage-db-closure/README.md) binds to functions. A Rust 1.95.0 probe emits a
  24-byte record for each of the 21 distinct (file, line, column) triples, and all 28 #115 records are raw-equal
  to the probe record with the same triple. They are registered as 28 data windows (672 B, 28 relocation words,
  first-party `storage`, no dependency tag) in `research/data-windows/storage-db-src-locations.json`.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `db/src/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: the probe places one `core::panic::Location::caller()` call at each line and column, in files at
  the same workspace-relative paths (`probe-src/`). Rustc emits each record as its own 24-byte `.data.rel.ro`
  input section with one `R_X86_64_64` to the file name.
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality therefore confirms the record layout, the path spelling and the ownership of each record;
  it says nothing about the source text at those lines. Seven #115 records repeat a triple
  (for example `db_home.rs:21:24` three times), because the code that panics there was codegened in several units;
  each copy is its own window and compares to the same probe record.
- Unknown: the file-name strings themselves sit in merged `.rodata` and are not registered here.

## Reproduce

```sh
P=research/work-items/RE-009-i3910-storage-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_storage_db_src_locations_3910_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output
of `--scan`, `--objects`, `--verify` and `--register`.
