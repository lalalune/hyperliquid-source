# RE-007 #3916: 82 l1/src/clearinghouse and l1/src/spot_clearinghouse panic Location records as data windows

- Component: `risk` (`components.json` patterns `l1/clearinghouse/*` and `l1/spot_clearinghouse/*`). Target: Linux
  x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are
  ELF virtual addresses.
- Claim: `.data.rel.ro` holds 82 `core::panic::Location` records whose file name starts with `l1/src/clearinghouse/`
  or `l1/src/spot_clearinghouse/` and that no registered data window covered before this packet (`--scan` reports
  0 such records already registered). By file: clearinghouse/oracle/oracle.rs 33, clearinghouse/clearinghouse.rs 18,
  spot_clearinghouse/cl_trait.rs 15, clearinghouse/cl_trait.rs 3, impl_first_dex.rs 2, margin_table.rs 2,
  oracle/oracle_kind.rs 2, and one each in oracle/reference_oracle.rs, position.rs, position_map.rs, user_state.rs,
  spot_clearinghouse/impl_outcome.rs, spot_clearinghouse.rs and types.rs. A rustc 1.95.0 probe emits one 24-byte
  record for each of the 50 distinct (file, line, column) triples, and all 82 #115 records are raw-equal to the
  probe record with the same triple. They are registered as 82 data windows (1,968 B, 82 relocation words,
  first-party `risk`, no dependency tag) in [fp-risk-locations.json](../../data-windows/fp-risk-locations.json).
- No code window and no gate changes. All 82 are newly registered data windows.

## Method (the RE-006-i3915-orderbook-book-locations script)

[locations.py](locations.py) is the orderbook packet script with the file prefixes, shard, ids and component
changed. `--scan` also skips any record that an already registered data window covers (from
`research/data-windows.json` and its shards), so this packet never registers an extent twice. The probe source
uses a one-letter `#[track_caller]` helper `c()` whose `Location::caller()` returns the call site, placed at each
line and column in a file at the same workspace-relative path (`lib.rs` declares each file with a `#[path]` module).

## What the comparison shows, and what it does not

- Observation: each #115 record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points
  to the file name in `.rodata`, then the name length (u64), the line and the column (u32 each); no other dynamic
  relocation falls inside a record. `locations.py --verify` checks this against #115.
- Observation: rustc emits each probe record as its own 24-byte `.data.rel.ro` input section with one
  `R_X86_64_64` to the file name, and its 24 bytes equal the #115 record (both relocation words are zero).
- Observation ([readers.py](readers.py), [readers.tsv](readers.tsv)): a byte scan of `.text` for rip-relative
  displacements to each record finds 168 reads: 76 in registered `risk` windows, 84 in no
  registered window, and 8 in windows of other components (dex-registry 3, evm 2, info-api 1, foundation 2).
  The eight read the `oracle/oracle.rs:433:18`, `:438:18`, `oracle.rs:272:55` and `oracle_kind.rs:3:105`
  records: risk index and conversion checks inlined into other components' functions. The record names risk
  source, so the owner follows the file pattern, as in the orderbook packet. The scan is a candidate list (any
  4-byte value that happens to hit a record address counts); it is context, not part of the window comparison.
- Limit: the lines and columns were read from #115 (`target.json`), and the relocation addends are #115
  `.rela.dyn` values. Equality confirms the record layout, the path spelling and the owner of each record (by file
  pattern); it says nothing about the source text at those lines. 32 #115 records repeat the triple of another
  record (the panicking code was codegened in more than one unit); each copy is its own window and compares to
  the same probe record.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here.

## Reproduce

```sh
P=research/work-items/RE-007-i3916-risk-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_risk_locations_3916_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. [offline.log](offline.log)
holds the output of `--scan`, the toolchain line, `--build`, `--objects`, `--verify`, the reader summary and
`--register`. [probe-src](probe-src) is the workspace `--build` wrote.
