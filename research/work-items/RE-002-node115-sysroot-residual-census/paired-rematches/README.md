# RE-002 #3929 · Two replacements in the sysroot residual census

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d8a36add1cea14ed7e5e94841ea6dd8709917df.

The original checks applied old mismatch offsets to two new compiler bodies
under unchanged registry IDs. The [failure and test log](verification.log)
includes the first failure and the next one after replaying only the first
pair on 4bcc754a83. All nine earlier mismatches remain required. Each pair
uses its own authenticated report rows and source slices. No registry,
historical verdict or coverage changes.

| Target FDE | Previous record | Current record | Raw equal, old then new | Equal outside fields, old then new |
| --- | --- | --- | --- | --- |
| 0x26dfcd0..0x26dfe2e | HSE3 124 | Rematch 05 145 | 307, 310 of 350 | 307, 310 of 310 |
| 0x2a01ee0..0x2a01f6d | HSE2 343 | Anyhow message drops 2 | 107, 109 of 141 | 107, 109 of 109 |

The [object and ELF comparison](comparison.log) records every field and
literal delta. For remove_kv, offsets 184 and 185 select the displacement
of the zero store at 0x26dfd85. The target uses [rdx+0x160] in place of
[rdx+0x370]. At offset 330 the cleanup argument changes from [rsp+0x10]
to [rsp+0x30]. The next instruction calls 0x26b1e00. The inferred generic
arguments and full callee identity remain open.

For object_drop_front, the R_X86_64_RELATIVE entry at 0x6444bd8, 32 bytes
into the recorded String table, points to 0x2a01ee0. The normal and unwind
paths pass 80 in esi at 0x2a01f20 and 0x2a01f55. The previous object_drop
body passes 72. The corresponding jump and call use slot 0x64df4a0, whose
relative addend 0x635de30 is the registered _rjem_sdallocx entry. The
new compiler record names its references. The two field lists agree on
offset, kind, width and addend. Their targets are not interchangeable.
The exact target Anyhow version remains unknown.

## Replay

Run the focused suite from the repository root. Only the compiler replay
requires Rust 1.95.0 and the cached lockfile inputs.

    python3 -B -m unittest -v tests.test_sysroot_residual_census_115 \
        tests.test_sysroot_import_placements_115 tests.test_harness_rematch_115 \
        tests.test_audit_i3929_harness_same_extent_wave2_115 \
        tests.test_audit_i3929_harness_same_extent_wave3_115
    objdump -d -Mintel --start-address=0x26dfcd0 --stop-address=0x26dfe2e artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2a01ee0 --stop-address=0x2a01f6d artifacts/node/115/hl-node
    readelf -Wr artifacts/node/115/hl-node | grep -E '^000000000(6444bd8|64df4a0) '

The [compiler log](compiler.log) includes the selected build commands.
Use fresh scratch output directories. Only the selected sweep60 binary
is compiled for batch 05. The original link suppression also affected
host build scripts, so the replay applies it only to the target. For
Anyhow, selecting the two locked dependency packages and the pair probe
avoids the unrelated profiles. An initial trial without native jemalloc
used sdallocx instead of _rjem_sdallocx. The retained native build matches
all eight recorded relocation symbols. The exact compiler symbols and body
bytes of both new records match in ELF64 x86-64 relocatable objects.
Compare the STT_FUNC slices by section and st_value, then compare the
SHT_RELA entries in each slice by relative offset, type, width and addend.
Original candidates are replayed from their sealed compiler bytes.
Neither capture nor probe executable was run.

The [negative log](controls.log) retains 52 in-memory changes to IDs, pins,
intervals, sources, relocation selectors, old differences, target bytes
and the table slot. Each pair passed before and after the mutations.
The 18 unplaced fields, original source type identity and full linked
equivalence remain open. The repository-wide verification on the base
stopped on an unrelated fees test manifest entry.
