# RE-010 #3924: Timed & Recording Outer Routers and Shared Admission Helpers (`+8,307 B`, 5 FDEs)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-dispatch` (Issue #3924)
- **Compiler:** `rustc 1.95.0` (LLVM 22.1.2, edition 2021, `-C opt-level=3`, `-C overflow-checks=yes`)
- **Claim status:** Observation for all FDE extents, compiled object bytes, relocation targets, GOT slots, and `.rodata` jump tables. Closes all 6/6 compiled outer/inner routers and all 5/5 shared freeze/user-class admission helpers across `central`, `timed`, and `recording` copies.

## Summary of Matched `#115` FDEs (`8,307 B` total)

| Window ID | Target FDE (end excl.) | Size | Jump Table (`.rodata`) | Non-Reloc Match | Relocs Bound |
| --- | --- | ---: | --- | ---: | ---: |
| `node115-fp-action-dispatch-timed-outer-54a3a00` | `0x54a3a00..0x54a4468` | 2,664 B | `0x92688c` (92/92 arms) | 2,264 / 2,264 | 100 / 100 |
| `node115-fp-action-dispatch-recording-outer-54a2f90` | `0x54a2f90..0x54a39f8` | 2,664 B | `0x92671c` (92/92 arms) | 2,264 / 2,264 | 100 / 100 |
| `node115-fp-action-dispatch-timed-freeze-5551140` | `0x5551140..0x555153b` | 1,019 B | `0x926b2c` (5/5 arms) | 987 / 987 | 8 / 8 |
| `node115-fp-action-dispatch-timed-user-class-5551540` | `0x5551540..0x5551914` | 980 B | `0x926b40` (5/5 arms) | 924 / 924 | 14 / 14 |
| `node115-fp-action-dispatch-recording-user-class-5551920` | `0x5551920..0x5551cf4` | 980 B | `0x926b54` (5/5 arms) | 924 / 924 | 14 / 14 |

## Key Structural Findings

1. **Timed & recording outer routers (`0x54a3a00`, `0x54a2f90`):** Differ from the central outer router (`0x2bda7c0`, 2,661 B) by a single 3-byte ABI difference on arm 28 (`spot_user`): passing `&u32` (`add r15, 8; ... mov rcx, r15`) instead of loading `u32` by value (`mov ecx, dword ptr [r15 + 8]`). Both routers bind all 92/92 copy-specific wrapper VAs from `RE-010-node115-action-entry-inventory/entries.tsv` plus all 8 runtime/unwind targets (`feature` GOT `0x64e1028`, `clock` `0x5c842e0`, `elapsed` `0x5c84210`, `drop_in_place` `0x5620aa0`, `_Unwind_Resume` `0x63f0a50`, `panic_in_cleanup` GOT `0x64df4c0`).
2. **Recording-copy `+0xb70` state layout shift (`0x5551920`):** The recording copy of `Exchange` shifts `dexes` from `+0x7c0` to `+0x1330` and `users` from `+0x968` to `+0x14d8` (`+0xb70`, matching the `+0xb70` shift observed in `RE-010-node115-dispatch-arm-emulation` for `0xb9a -> 0x170a` and `0x42ad -> 0x4e1d`). Compiling `admission-user-class` with those offsets reproduces all 924/924 non-relocation bytes and 14/14 relocations of `0x5551920`.

## Reproduce & Verify

The shared `ad_val_ref` harness needs the nine crates.io packages pinned in
its lockfile. On a machine with an empty Cargo cache, prepare these once
before the offline checks with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml`.

```sh
python3 research/work-items/RE-010-node115-timed-recording-routers-and-admission/verify.py
(cd research/work-items/RE-010-node115-timed-recording-routers-and-admission && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_action_dispatch_timed_recording_routers_admission_115 -v
```
