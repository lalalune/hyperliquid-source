# RE-012: Which data objects do the registered transport functions of node #115 reference?

- Component: `transport` (issue #3911), non-function work
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static analysis of the ELF only; nothing is executed.
- Claim status: measurement. It registers nothing and changes no gate.

## Method

[data_refs.py](data_refs.py) takes every first-party transport window of the registry (component `transport`, no
dependency tag), decodes the target bytes with capstone, and collects every RIP-relative memory operand whose
address lies outside `.text`, the PLT and the GOT. Each distinct address is looked up in the registered data windows
of every component (`research/data-windows/*.json`). For `.data.rel.ro` targets that hold a `R_X86_64_RELATIVE`
pointer to a `.rs` path followed by its length, the panic Location (path, line, column) is decoded.

## Result ([summary.tsv](summary.tsv), [references.tsv](references.tsv))

| Section | Distinct targets | In a registered data window |
| --- | ---: | ---: |
| `.rodata` | 251 | 27 |
| `.data.rel.ro`, panic Locations | 127 | 67 |
| `.data.rel.ro`, other | 50 | 3 |
| `.data` | 25 | 0 |
| **Total** | **453** | **97** |

240 consumer windows; numbers from [offline.log](offline.log).

Observations:

- All 37 `net_utils` panic Locations that transport code references are registered under transport (the 68 `net_utils`
  Location records and 12 file-name strings of [RE-012-node115-m-transport-b](../RE-012-node115-m-transport-b/README.md)).
  The other 30 covered Locations belong to foundation (16, the `base` crate) and to dependency-tagged windows of
  foundation, bridge, serialization and storage.
- The 127 Locations name `net_utils` 37 times, vendored tokio 21, lz4_flex 20, `base` 16, the Rust sysroot 15,
  serde_json 11, rmp-serde 4, `z_forks` 2 and serde_core 1. A Location shows where code was written; generic code
  instantiated in transport functions carries its crate's path.
- Of the 27 covered `.rodata` targets, 7 are in transport windows (literals and the dispatch table at `0x8f5f14`);
  the rest are pooled constants or literals of foundation (`native-libraries`, `vendored-crates`), serialization and vaults.
- `.data` slots `0x64f01c0` and `0x64f01d8` are each read by 27 transport functions (the `limited_decode` and
  `maybe_block_in_place` family); `0x64f0190`..`0x64f01a8` only by the two frame readers `0x2b788e0` and `0x5ab4390`.
- 356 targets (224 `.rodata`, 107 `.data.rel.ro`, 25 `.data`) have no data window.

Limits:

- Only RIP-relative operands are counted. Data reached through another data object (vtable entries, pointer tables,
  Location file strings) is not followed, so the list is a lower bound of the data that transport code needs.
- Uncovered targets have no extent: the ELF has no symbols, so each row is an address, not a sized object.
- A target counts as covered when any data window of any component contains it; this does not say who owns it.
- Data windows are read from `research/data-windows/*.json`, `research/data-windows.json` and every shard that file lists
  (some live in work-item directories). Before 2026-12-23 the script read only the first set and missed those shards.

## Reproduce

```
python3 research/work-items/RE-012-node115-transport-data-references/data_refs.py          rewrites references.tsv and summary.tsv
python3 research/work-items/RE-012-node115-transport-data-references/data_refs.py --check  compares them with the registry now
```

The counts move whenever transport or data windows are registered or moved; rerun and commit the new tables with the log.
