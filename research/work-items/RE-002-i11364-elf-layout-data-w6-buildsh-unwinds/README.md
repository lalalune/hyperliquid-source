# RE-002 #11364: Standalone `.rs` / `build.sh` `.eh_frame`, `.gcc_except_table`, and `.eh_frame_hdr` rebuilds (Wave 6)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` via offline `build.sh` packet scripts unwrapped through `prior_candidate` chains.
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Summary (Wave 1)

| Section | Records | Windows | Raw-equal bytes | Compiled bytes | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `.eh_frame` | 614 | 204 | 40,272 B | 33,748 B | link-filled reloc fields: 6,524 B |
| `.gcc_except_table` | 403 | 393 | 17,175 B | 17,175 B | unique tables in section: 43 |
| `.eh_frame_hdr` | 614 | 211 | 4,912 B | — | derived from registered FDEs |
| **Total** | **1,631** | **808** | **62,359 B** | — | 0 overlaps |

## Verification

- `python3 -O -B register.py --check` (1,017 records, 0 stale owners)
- `python3 -O -B register.py --self-test` (6/6 corruptions rejected)
- `python3 -O -B hdr.py --check` (614 entries)
- `python3 -O -B hdr.py --self-test` (7/7 corruptions rejected)
- `python3 -O -B -m unittest tests.test_elf_layout_data_w6_buildsh_unwinds`
