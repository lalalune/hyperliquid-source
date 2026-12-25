# RE-002 #11364: Standalone `.rs` / `build.sh` `.eh_frame`, `.gcc_except_table`, and `.eh_frame_hdr` rebuilds (Wave 6)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` via offline `build.sh` packet scripts unwrapped through `prior_candidate` chains.
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Summary (Waves 1–3 cumulative)

| Section | Records | Windows | Raw-equal bytes | Compiled bytes | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `.eh_frame` | 1,177 | 587 | 83,236 B | 70,324 B | link-filled reloc fields: 12,912 B |
| `.gcc_except_table` | 871 | 850 | 46,962 B | 46,962 B | unique tables in section: 100 |
| `.eh_frame_hdr` | 1,177 | 602 | 9,416 B | — | derived from registered FDEs |
| **Total** | **3,225** | **2,039** | **139,614 B** | — | 0 overlaps |

## Verification

- `python3 -O -B register.py --check` (2,048 records, 0 stale owners)
- `python3 -O -B register.py --self-test` (6/6 corruptions rejected)
- `python3 -O -B hdr.py --check` (1,177 entries)
- `python3 -O -B hdr.py --self-test` (7/7 corruptions rejected)
- `python3 -O -B -m unittest tests.test_elf_layout_data_w6_buildsh_unwinds`

## Wave 5 expansion

Added **+760 net-new FDEs (+34,532 B)**, **+246 net-new LSDAs (+16,289 B)**, and **+760 `.eh_frame_hdr` entries (+6,080 B)** (**+56,901 B net-new raw-equal**) harvested from cached native/Rust archives (`librocksdb.a`, `libsnappy.a`, `libjemalloc_pic.a`, sysroot `.rlib`s), standalone `.rs` probes, and the top 120 previously unswept `Cargo.toml` / `build.sh` packets.

Cumulative totals: **2,730 FDEs (135,816 B, 1,664 windows)** + **1,141 LSDAs (65,048 B, 1,119 windows)** + **2,730 `.eh_frame_hdr` entries (21,840 B, 1,700 windows)** = **222,704 B across 4,483 raw-equal windows** (`0` stale owners, `6/6` + `7/7` corruption controls rejected, `0` overlaps).

## Records given up to another packet (2026-12-25)

`RE-002-i11364-elf-layout-data-w3-unwind-rebuilds` (859561445d) and wave 6 of this packet (303ab1983a) landed two minutes apart and registered
the same 23 records, so data windows overlapped on main and `tools/byte_progress.py` refused to load. `register.py` and `hdr.py` were rerun
unchanged; they leave out what another shard already gives. The packet now has 4,764 records and 3,249 `.eh_frame_hdr` entries. No node byte lost its
window. The counts in the sections above and `offline.log` are from before this step; `summary.json` and `hdr/summary.json` have the current ones.
