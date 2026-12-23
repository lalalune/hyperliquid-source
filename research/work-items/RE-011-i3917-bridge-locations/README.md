# RE-011 #3917: the 7 bridge panic Location records of node #115 as data windows

- Component: `bridge` (`l1/src/bridge2.rs`, `l1/src/bridge_request.rs`, the two files `research/components.json` gives
  bridge). Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: `.data.rel.ro` holds exactly 7 `core::panic::Location` records that name a bridge file (bridge2.rs 6,
  bridge_request.rs 1). A Rust 1.95.0 probe emits a 24-byte record for each (file, line, column) triple, and all 7
  node #115 records are raw-equal to the probe record with the same triple. They are registered as 7 data windows
  (168 B, 7 relocation words, first-party `bridge`, no dependency tag) in
  `research/data-windows/bridge-l1-src-locations.json`.

## Records and their users

`refs.py` finds every RIP-relative `lea` of a record in `.text` and names the complete FDE that holds it (FDE extents
and owners from the RE-001 function owners table). Each record is loaded only by bridge-owned functions:

| Record | Location | Loaded by (FDE) |
| --- | --- | --- |
| `0x648c3d0` | bridge2.rs:177:40 | `0x44d7b10` (registered bridge) |
| `0x648c3e8` | bridge2.rs:178:45 | `0x44d7b10` (registered bridge) |
| `0x648c400` | bridge2.rs:385:43 | `0x44d7f10` (registered bridge) |
| `0x648c418` | bridge2.rs:145:95 | `0x44d83f0` (registered bridge) |
| `0x648c430` | bridge2.rs:147:68 | `0x44d83f0` (registered bridge) |
| `0x648f278` | bridge_request.rs:83:78 | `0x4526e40` (registered bridge) |
| `0x64bc8a8` | bridge2.rs:477:60 | `0x5afedf0` and `0x5aff7c0`, two loads each (statistics pair, not yet compared) |

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to
  the file name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other dynamic
  relocation falls inside a record. `locations.py --verify` checks this against the target.
- Observation: the probe (`probe-src/`) places one `Location::caller()` call at each line and column, in files at the
  same workspace-relative paths. Rustc emits each record as its own 24-byte `.data.rel.ro` input section with one
  `R_X86_64_64` to the name.
- Limit: the lines and columns were read from the target (`target.json`), and the slot addends are target
  `.rela.dyn` values. Equality confirms the record layout, the path spelling and the owner of each record; it says
  nothing about the source text at those lines.
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here. This packet adds data bytes
  only. It changes no function count and no gate.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 $P/refs.py
python3 tools/run_tests.py --only tests/test_bridge_l1_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` and `--register` the data windows. `offline.log` holds the output of
`--scan`, `--build`, `--objects`, `--verify`, `refs.py` and `--register` from one run. The script is
`RE-009-node115-abci-locations/locations.py` with the file filter, module layout, ids and component changed.
