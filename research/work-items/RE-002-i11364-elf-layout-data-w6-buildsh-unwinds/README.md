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
