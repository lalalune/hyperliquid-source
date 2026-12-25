# RE-001 node 115: dependency panic Location records referenced by foundation code, as data windows (issue 3906)

- Component: `foundation` (code that references the records); every window carries a dependency tag
  (`vendored-crates` 112, `rust-std` 17, `rust-alloc` 17, `rust-core` 11). Target: `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: the [foundation data closure](../RE-001-node115-foundation-data-closure/README.md) listed 157 open
  `core::panic::Location` targets of registered foundation code. All 157 name a dependency file (49 distinct
  file/line/column triples: serde_json 72 records, rmp-serde 18, std 17, alloc 17, core 11, serde_core 7,
  hashbrown-0.15.2 4, serde 3, tokio 3, url 2, chrono 1, subtle 1, parking_lot 1). A Rust 1.95.0 probe emits one
  24-byte record per triple, and all 157 #115 records are raw-equal to the probe record with the same triple.
  They are registered as 157 data windows (3,768 B, 157 relocation words) in
  `research/data-windows/foundation-dependency-locations.json`. They are dependency data, not first-party credit.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the file name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other dynamic
  relocation falls inside a record. `locations.py --verify` checks this against #115.
- Observation: the names are absolute build paths, `/home/ubuntu/hl/code_Mainnet/z_vendor/<crate>/src/...` and
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/<std|alloc|core>/src/...`. The probe writes each file
  under `DIR/hl/` or `DIR/rs/` with a `[track_caller]` helper call at each line and column, includes them in one
  crate through `path` attributes, and builds with `--remap-path-prefix DIR/hl=/home/ubuntu/hl/code_Mainnet` and
  `--remap-path-prefix DIR/rs=/rustc/59807616e...`, so rustc writes the same name text.
  [probe-src/](probe-src/) is the generated workspace of the logged build (its `lib.rs` names that scratch directory).
- Limit: the lines and columns were read from #115 (`target.json`), and the slot addends are #115 `.rela.dyn`
  values. Equality confirms the record layout and the path spelling; it says nothing about the source text at those
  lines. 108 records repeat a triple because the panicking code was codegened in several units.
- Limit: the scope is the records that registered foundation code references, not every dependency Location in #115.
  Targets another packet already covers are left out (`0x63fe278`, std `sync/once.rs:219:20`, is registered by storage).
- Unknown: the file-name strings in merged `.rodata` are not registered here.

## Reproduce

```sh
P=research/work-items/RE-001-node115-foundation-dependency-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_foundation_dependency_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then `--objects DIR`.
`--scan` rewrites `target.json` from the closure's `refs.tsv` (open targets, or targets already covered by these
windows) and `--register` writes the data windows. [offline.log](offline.log) holds the output of `--scan`,
`--build`, `--objects`, `--verify` and `--register` from a fresh directory. Method:
[RE-001-node115-foundation-base-src-locations](../RE-001-node115-foundation-base-src-locations/README.md) with remapped paths.
