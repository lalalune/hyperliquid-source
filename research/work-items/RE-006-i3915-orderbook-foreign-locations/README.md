# RE-006 #3915: 10 panic Location records that orderbook functions read and no packet covered

- Component: data closure of `orderbook` (issue #3915). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses
  are ELF virtual addresses.
- Input: the 30 `.data.rel.ro` location rows that
  [RE-006-i3915-orderbook-data-inventory](../RE-006-i3915-orderbook-data-inventory/README.md) `coverage.tsv` lists as
  `open` (read by inventoried orderbook functions, no data window). 20 of them are already registered by
  `RE-004-node115-m-assets-b` (`node115-assets-site-*`, l1/src/qtys, spot_meta, perp_meta); `--scan` lists them as
  already registered and leaves them out.
- Claim: the other 10 records are raw-equal (24 B each, 240 B, 10 relocation words) to the records a rustc 1.95.0 probe
  emits for the same file, line and column. They are registered as 10 data windows in
  [orderbook-foreign-locations.json](../../data-windows/orderbook-foreign-locations.json):
  - 4 first-party `dex-registry` records (owner from the `research/components.json` pattern of the file name):
    `l1/src/dex_registry/perp_dex.rs:29:29`, `:34:33`, `l1/src/dex_registry/clearinghouses.rs:11:29`, `:17:33`;
  - 6 vendored-crate records, component `orderbook` (their readers) with dependency tag `vendored-crates`, not
    first-party credit: hashbrown-0.15.2 `raw/mod.rs:1886:29`, indexmap `map.rs:762:26` (3 copies), rmp-serde
    `encode.rs:525:17`, itoa `lib.rs:215:1`.
- No code window and no gate change.

## Method

[locations.py](locations.py) reuses the probe source writer and object reader of
[RE-006-i3915-orderbook-book-locations](../RE-006-i3915-orderbook-book-locations/README.md) (each record comes from a
`track_caller` helper `c()` called at the recorded line and column). l1/src files sit at the same
workspace-relative path; vendored files sit under `probe-src/hl/` and `--remap-path-prefix` maps that to
`/home/ubuntu/hl/code_Mainnet`, the prefix #115 records carry.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word whose `.rela.dyn` addend points to the file name, then the
  name length, line and column; no other dynamic relocation falls inside a record (`--verify` checks this).
- Limit: lines and columns were read from #115 (`target.json`), and the name addends are #115 `.rela.dyn` values.
  Equality confirms the layout, the path spelling and the owner by file name, nothing about the source text at those
  lines. One triple (indexmap `map.rs:762:26`) occurs three times, so the probe emits 8 sections for 10 records.
- Unknown: the file-name strings in merged `.rodata` are not registered here.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-orderbook-foreign-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_foreign_locations_3915_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `--scan`, `--build DIR` (new directory), `--objects DIR`, `--verify`,
`--register`. [offline.log](offline.log) holds the output of all five; [probe-src](probe-src) is the workspace
`--build` wrote.
