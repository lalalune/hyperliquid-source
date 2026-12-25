# RE-001 #3914: the 13 l1-shared panic Location records as data windows

- Component: `l1-shared` (issue 3914). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 13 `core::panic::Location` records that name one of the eight
  l1-shared source files of the issue scope (agent_tracker.rs 1, bole/user_state.rs 2, chain_ext.rs 1,
  hyperliquidity.rs 1, nonce_set.rs 1, raw_signature_tracker.rs 2, simulate_panic.rs 1, utils.rs 4). A Rust 1.95.0
  probe emits one 24-byte record for each of the 10 distinct (file, line, column) triples, and all 13 #115 records are
  raw-equal to the probe record with the same triple. They are registered as 13 data windows (312 B, 13 relocation
  words, first-party `l1-shared`, no dependency tag) in `research/data-windows/l1-shared-l1-src-locations.json`.
  No earlier data window covered any of them.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `l1/src/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks this against #115.
- Observation: the probe places one `Location::caller()` call (alias `L`) at each line and column, in files at
  the same workspace-relative paths (`probe-src/l1/src/`). Rustc emits each record as its own 24-byte
  `.data.rel.ro` input section with one `R_X86_64_64` to the name.
- Limit: the lines and columns were read from #115 (`target.json`) and the slot addends are #115 `.rela.dyn`
  values. Equality confirms the record layout, the path spelling and which file each record names; it says nothing
  about the source text at those lines. Three triples occur twice (raw_signature_tracker.rs:231:9,
  bole/user_state.rs:239:44, utils.rs:19:42): the panicking code was codegened in two units, and each copy is its
  own window comparing to the same probe record.
- Ownership: a record is credited to l1-shared because the file it names is in the issue scope. bole/user_state.rs
  is the one bole file in that scope; every other `l1/src/bole` path stays with its own component.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here. The functions that use these
  records are counted in `research/byte-windows/`; this packet adds data bytes only and changes no function count.

## Reproduce

```sh
P=research/work-items/RE-001-i3914-l1-shared-src-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_l1_shared_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output
of every step. The script is adapted from [RE-009-node115-abci-locations](../RE-009-node115-abci-locations/README.md).
