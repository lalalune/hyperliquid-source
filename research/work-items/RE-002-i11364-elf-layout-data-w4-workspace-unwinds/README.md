# RE-002 #11364: Workspace Cargo harness `.eh_frame`, `.gcc_except_table`, and `.eh_frame_hdr` rebuilds (Wave 4)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` (`-C save-temps -C linker=/usr/bin/true`, `--offline --locked --workspace`).
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Summary (Waves 1–3 cumulative)

`RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/extract.py` only rebuilt single-package Cargo manifests containing `[package]`, skipping 479 Cargo `[workspace]` manifests. This packet rebuilds those workspace harnesses offline with `rustc +1.95.0` and registers every byte-exact `.eh_frame` FDE, `.gcc_except_table` LSDA, and derived `.eh_frame_hdr` entry for registered Node #115 `.text` windows not covered by earlier packets.

| Section | Records | Windows | Raw-equal bytes | Compiled bytes | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `.eh_frame` | 3,485 | 2,850 | 248,868 B | 213,136 B | link-filled reloc fields: 35,732 B |
| `.gcc_except_table` | 894 | 885 | 47,872 B | 47,872 B | unique tables in section: 216 |
| `.eh_frame_hdr` | 3,485 | 2,879 | 27,880 B | — | derived from registered FDEs |
| **Total** | **7,864** | **6,614** | **324,620 B** | — | 0 overlaps |

## Reproduction and verification

- Extract workspace object unwind records: `python3 -O -B extract.py`
- Register shards and `evidence_sha256` pins: `python3 -O -B register.py && python3 -O -B hdr.py`
- Verify determinism and corruption controls:
  - `python3 -O -B register.py --check` (recomputes all 4,379 records, 0 stale owners)
  - `python3 -O -B register.py --self-test` (6/6 corruption controls rejected)
  - `python3 -O -B hdr.py --check` (verifies all 3,485 `.eh_frame_hdr` entries)
  - `python3 -O -B hdr.py --self-test` (7/7 corruption controls rejected)
  - `python3 -O -B -m unittest tests.test_elf_layout_data_w4_workspace_unwinds` (4/4 pass)
