# RE-009 node 115: the 57 l1/src/abci panic Location records as data windows (issue 3923)

- Component: `abci` (`l1/src/abci/*`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 57 `core::panic::Location` records that name an `l1/src/abci` file
  (state.rs 25, engine.rs 22, hash_signature_tracker.rs 8, abci_hash.rs 2), the 57 Locations that the
  [abci closure](../RE-009-node115-abci-closure/README.md) binds to functions. A Rust 1.95.0 probe emits a 24-byte
  record for each of the 34 distinct (file, line, column) triples, and all 57 #115 records are raw-equal to the
  probe record with the same triple. They are registered as 57 data windows (1,368 B, 57 relocation words,
  first-party `abci`, no dependency tag) in `research/data-windows/abci-l1-src-locations.json`.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `l1/src/abci/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: the probe places one `Location::caller()` call (through the alias `use core::panic::Location as L`)
  at each line and column, in files at the same workspace-relative paths (`probe-src/l1/src/abci/`). The alias is
  needed because two records share a line 18 columns apart (`state.rs:151:17` and `151:35`), too close for the full
  path. Rustc emits each record as its own 24-byte `.data.rel.ro` input section with one `R_X86_64_64` to the name.
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality therefore confirms the record layout, the path spelling and the ownership of each record;
  it says nothing about the source text at those lines. 23 records repeat a triple (for example state.rs:151:17 at
  0x6437460 and again at 0x649d9c8), because the code that panics there was
  codegened in two units; each copy is its own window and compares to the same probe record.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here. The functions that use these
  records are counted in `research/byte-windows/`; this packet adds data bytes only and changes no function count.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_abci_l1_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output
of `--scan`, `--build`, `--objects`, `--verify` and `--register`. The script is adapted from
[RE-009-i3910-storage-locations](../RE-009-i3910-storage-locations/README.md).
