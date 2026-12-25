# RE-008 node 115: the 115 node/src/consensus panic Location records as data windows (issue 3926)

- Component: `consensus` (`node/src/consensus/*`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 115 `core::panic::Location` records that name a `node/src/consensus` file
  (server.rs 43, rpc.rs 17, execution_state.rs 11, state.rs 9, mempool.rs 8, config.rs 5, network.rs 5,
  node_ips.rs 3, validator_stakes.rs 2, liner.rs 2, timer.rs 2, validator_set.rs 2, heartbeat_tracker.rs 2,
  signature_tracker.rs 1, latency_samplers.rs 1, types.rs 1, signed.rs 1), the 115 panic Locations that the
  [mapped inventory](../RE-008-node115-consensus-mapped-inventory/README.md) counts. A Rust 1.95.0 probe emits a
  24-byte record for each of the 102 distinct (file, line, column) triples, and all 115 #115 records are raw-equal
  to the probe record with the same triple ([offline.log](offline.log), `--verify`). They are registered as 115 data
  windows (2,760 B, 115 relocation words, first-party `consensus`, no dependency tag) in
  `research/data-windows/consensus-node-src-locations.json`.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the `node/src/consensus/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each).
  No other dynamic relocation falls inside a record. `locations.py --verify` checks all of this against #115.
- Observation: the probe places one `Location::caller()` call (through the alias `use core::panic::Location as L`)
  at each line and column, in files at the same workspace-relative paths (`probe-src/node/src/consensus/`).
  Rustc emits each record as its own 24-byte `.data.rel.ro` input section with one `R_X86_64_64` to the name.
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality therefore confirms the record layout, the path spelling and the ownership of each record;
  it says nothing about the source text at those lines. 13 records repeat a triple (for example
  execution_state.rs:128:34 at 0x6448148 and again at 0x649cce0), because the code that panics there was codegened
  in two units; each copy is its own window and compares to the same probe record.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here. The functions that use these
  records are counted in `research/byte-windows/`; this packet adds data bytes only and changes no function count.

## Reproduce

```sh
P=research/work-items/RE-008-node115-consensus-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_consensus_node_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output
of `--scan`, `--build`, `--objects`, `--verify` and `--register`. The script is adapted from
[RE-009-node115-abci-locations](../RE-009-node115-abci-locations/README.md).
