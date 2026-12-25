# RE-002 #11364 elf-layout-data w4: unwind records from Cargo `[workspace]` harnesses

- **Component ID**: per window, the owner of the function's current `.text` window
- **Target release and full SHA-256**: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status**: observation. Part of #11364 (delivery area 4 of #3929). Each registered FDE,
  exception table, and `.eh_frame_hdr` search-table entry is derived from rustc 1.95.0 objects
  compiled offline from committed Cargo `[workspace]` harnesses (never linked or run). No `.text`
  credit and no acceptance gate is requested.

## Why this packet

[RE-002-i11364-elf-layout-data-w3-unwind-rebuilds](../RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/README.md)
only built manifests containing `[package]`, skipping 479 Cargo `[workspace]` harnesses (e.g.
`RE-002-node115-trading-state-encoders/harness`,
`RE-001-node115-foundation-l1-map-serde-visitors/harness`,
`RE-008-node115-vendored-p02-decoders/harness`, `RE-010-i3919-exchange-state-readers/harness`).
`extract.py` builds those `[workspace]` harnesses offline (`cargo +1.95.0 build --release --offline
--locked --workspace --target x86_64-unknown-linux-gnu`, `-C save-temps -C linker=/usr/bin/true`)
and binds compiled functions to open registered `.text` windows using the exact `w3` matcher and
`RE-002-node115-unwind-data-windows` / `w2` link-field derivation.

## Wave 1 result (25 workspace harnesses)

| Section | Records | Windows | Bytes | Filled link-field bytes | Compiled bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `.eh_frame` | 2,288 | 1,958 | 168,652 | 23,512 | 145,140 |
| `.gcc_except_table` | 236 | 236 | 13,729 | 0 | 13,729 |
| `.eh_frame_hdr` | 2,288 | 1,980 | 18,304 | — | — |
| **Total net-new raw-equal** | **4,812** | **4,174** | **200,685** | **23,512** | **158,869** |

Records already registered by another shard (`516` `.eh_frame`, `1,275` `.gcc_except_table`) are
left out so the registry never double counts bytes.

## Controls and verification

- Deterministic double import: two consecutive `register.py` + `hdr.py` runs produce identical
  SHA-256 digests across all packet binaries, tables, summaries, and shards.
- `register.py --check` recomputes all 2,524 committed records against node #115 (0 stale owners).
- `register.py --self-test` rejects all 6 corruptions (flipped CFA byte, flipped LSDA byte, wrong
  function, wrong CIE, missing `.text` window, extended `.text` window).
- `hdr.py --check` verifies all 2,288 committed `.eh_frame_hdr` entries; `hdr.py --self-test`
  rejects all 7 corruptions.
- `tools/byte_window_overlaps.py` confirms 0 overlaps across the full registry.
- `python3 -O -B -m unittest tests.test_elf_layout_data_w4_workspace_unwinds -v`: 4/4 OK.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w4-workspace-unwinds
python3 $p/extract.py --run --no-data --limit 720 --max 150 --workers 3 --jobs 4
python3 $p/register.py && python3 $p/register.py --check && python3 $p/register.py --self-test
python3 $p/hdr.py && python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 -O -B -m unittest tests.test_elf_layout_data_w4_workspace_unwinds -v
python3 tools/byte_window_overlaps.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
