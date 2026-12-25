# RE-002 #11364: Standalone `.rs` / `build.sh` `.eh_frame`, `.gcc_except_table`, and `.eh_frame_hdr` rebuilds (Wave 6)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Compiler: `rustc +1.95.0` via offline `build.sh` packet scripts unwrapped through `prior_candidate` chains.
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Summary (Waves 1–2 cumulative)

| Section | Records | Windows | Raw-equal bytes | Compiled bytes | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `.eh_frame` | 930 | 361 | 64,460 B | 54,408 B | link-filled reloc fields: 10,052 B |
| `.gcc_except_table` | 653 | 632 | 36,759 B | 36,759 B | unique tables in section: 49 |
| `.eh_frame_hdr` | 930 | 377 | 7,440 B | — | derived from registered FDEs |
| **Total** | **2,513** | **1,370** | **108,659 B** | — | 0 overlaps |

## Verification

- `python3 -O -B register.py --check` (1,583 records, 0 stale owners)
- `python3 -O -B register.py --self-test` (6/6 corruptions rejected)
- `python3 -O -B hdr.py --check` (930 entries)
- `python3 -O -B hdr.py --self-test` (7/7 corruptions rejected)
- `python3 -O -B -m unittest tests.test_elf_layout_data_w6_buildsh_unwinds`
