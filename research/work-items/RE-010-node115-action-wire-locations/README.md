# RE-010 node 115: the 13 l1/src/action panic Location records as data windows (issue 3912)

- Component: `action-wire` (`l1/src/action/*`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 13 `core::panic::Location` records that name an `l1/src/action` file
  (rmp_signable.rs 3, user_outcome.rs 4, vault_transfer.rs 2, vote_global.rs 2, withdraw3.rs 2), the 13 Locations of
  the [action-wire closure](../RE-010-node115-action-wire-closure/README.md). A Rust 1.95.0 probe emits a 24-byte
  record for each of the 6 distinct (file, line, column) triples, and all 13 #115 records are raw-equal to the probe
  record with the same triple. They are registered as 13 data windows (312 B, 13 relocation words, first-party
  `action-wire`, no dependency tag) in `research/data-windows/action-wire-l1-src-locations.json`. None of the 13
  addresses was covered by a data window before (checked against `research/data-windows/*.json` at main 9d073155d1).

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `l1/src/action/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: the probe places one `Location::caller()` call at each line and column, in files at the same
  workspace-relative paths (`probe-src/l1/src/action/`). Rustc emits each record as its own 24-byte `.data.rel.ro`
  input section with one `R_X86_64_64` to the name.
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality therefore confirms the record layout, the path spelling and the ownership of each record; it says
  nothing about the source text at those lines. 7 records repeat a triple (rmp_signable.rs:14:55 three times, the
  others twice), because the code that panics there was codegened in more than one unit; each copy is its own window
  and compares to the same probe record.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here. The functions that use these
  records are counted in `research/byte-windows/`; this packet adds data bytes only and changes no function count.
- The 11 records outside `vote_global.rs` are the open action-wire Locations of
  [RE-010-node115-action-wire-data-inventory](../RE-010-node115-action-wire-data-inventory/README.md); that packet
  keeps its coverage snapshot from before this registration.

## Reproduce

```sh
P=research/work-items/RE-010-node115-action-wire-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_action_wire_l1_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output
of `--scan`, `--build`, `--objects`, `--verify` and `--register`. The script is
[RE-009-node115-abci-locations](../RE-009-node115-abci-locations/README.md) `locations.py` with the path prefix,
packet, shard, id prefix and component changed.
