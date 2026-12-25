# RE-001 3925 · vaults: the 9 panic Location records that name vaults source files

- Component: `vaults` (`l1/src/vault/mod.rs`, `l1/src/sub_account.rs`). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 9 `core::panic::Location` records whose file name starts with `l1/src/vault/`
  or is `l1/src/sub_account.rs` (8 in `vault/mod.rs`, 1 in `sub_account.rs`; list in [target.json](target.json)).
  A Rust 1.95.0 probe emits one 24-byte record per file, line and column, and all 9 node 115 records are raw-equal to
  the probe record with the same triple. They are registered as 9 data windows (216 B, 9 relocation words, `vaults`,
  no dependency tag) in `research/data-windows/vaults-src-locations.json`.
- Effect on the vaults data census ([census.py](../RE-001-i3925-vaults-rodata-literals/census.py), RIP-relative
  references of the functions the [vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md) assigns to
  vaults): references into `.data.rel.ro` without a data window go from 164 to 155. All 9 records are among the
  referenced ones. [offline.log](offline.log) holds the scan, build, objects, verify and register output.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to the
  file name in `.rodata`, then the name length (u64), the line and the column (u32 each). `locations.py --verify`
  checks the slot, the absence of other dynamic relocations in the record, the name text and the record digest.
- Method: the script is the [foundation base/src packet](../RE-001-node115-foundation-base-src-locations/README.md)
  script with the vaults file prefixes and a probe crate `l1` (`src/vault/mod.rs`, `src/sub_account.rs`). The probe
  calls a `#[track_caller]` helper `c()` at each line and column ([probe-src/](probe-src/)).
- Limit: the lines and columns were read from node 115 (`target.json`), and the name addends are node 115 `.rela.dyn`
  values. Equality confirms the record layout, the path spelling and the owner of each record (the panic site is
  vaults source text, wherever the code was inlined). It says nothing about the source text at those lines.
- Not included: Location records whose name mentions vaults but whose path belongs to another module:
  `l1/src/exchange/impl_vault.rs` (6 records) and `l1/src/action/vault_transfer.rs` (2). Their owner is left to those
  components. The file-name strings themselves (merged `.rodata`) are not registered.
- Unknown: the remaining 155 vaults `.data.rel.ro` references (Location records that name dependency files or
  `l1/src/qtys`, vtables and other records) are not covered here.

## Reproduce

```sh
P=research/work-items/RE-001-i3925-vaults-src-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_vaults_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows.
