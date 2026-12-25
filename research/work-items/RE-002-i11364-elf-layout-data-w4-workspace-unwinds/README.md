# RE-002 #11364: Workspace Cargo harness `.eh_frame`, `.gcc_except_table`, and `.eh_frame_hdr` rebuilds (Wave 4)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` (`-C save-temps -C linker=/usr/bin/true`, `--offline --locked --workspace`) + `src/hl-node` + `tikv-jemalloc-sys` GCC 13.3.0.
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Summary (Waves 1–4 cumulative)

| Section | Records | Windows | Raw-equal bytes | Compiled bytes | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `.eh_frame` | 3,712 | 3,029 | 264,240 B | 226,400 B | link-filled reloc fields: 37,840 B |
| `.gcc_except_table` | 966 | 957 | 51,026 B | 51,026 B | unique tables in section: 249 |
| `.eh_frame_hdr` | 3,712 | 3,057 | 29,696 B | — | derived from registered FDEs |
| **Total** | **8,390** | **7,043** | **344,962 B** | — | 0 overlaps |

## Verification

- `python3 -O -B register.py --check` (4,678 records, 0 stale owners)
- `python3 -O -B register.py --self-test` (6/6 corruptions rejected)
- `python3 -O -B hdr.py --check` (3,712 entries)
- `python3 -O -B hdr.py --self-test` (7/7 corruptions rejected)
- `python3 -O -B -m unittest tests.test_elf_layout_data_w4_workspace_unwinds` (4/4 pass)
