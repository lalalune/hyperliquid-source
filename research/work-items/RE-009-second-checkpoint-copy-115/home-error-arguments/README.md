# RE-009 #3910 storage | Live home failure arguments

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ea876d70a6544295f9a1caca4e35fb48b365134. ELF VAs, exclusive ends.
Static offline comparison using the preceding home-error-cleanup Rust
package and its unchanged lockfile. No executable under test runs.

## Reproduce

From the checkout root with the locked crates cached, run

    q=research/work-items/RE-009-second-checkpoint-copy-115/home-error-arguments
    mkdir -p work
    bash "$q/replay.sh" >work/arguments.log
    diff "$q/results.log" work/arguments.log
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: At 0x4468984 the live restore error path calls
0x1500b90. Its IO display argument resolves through 0x64df4b0 to
0x5ca84b0. The adjacent display packet checked the operands at offsets
329, 454 and 479 but stopped before comparing their destinations.
Here each source VA comes from the corresponding linked operand.
Both text callbacks and the direct padding call at offset 72 converge
on the same source symbol and target slot 0x64df720. The second callback
reads the owned string layout. The number callback comes through
0x64e02e0. Roles are inferred from the linked Rust symbols and accesses.

| Target FDE | Raw equal | Four-byte relocation offsets |
| --- | --- | --- |
| 0x5ca7380..0x5ca7393 | 16/19 | 15 |
| 0x5cabde0..0x5cabdf4 | 17/20 | 16 |
| 0x167fa70..0x167fe99 | 1049/1065 | 189,267,293,852 |
| 0x1688c00..0x1688d14 | 268/276 | 32,255 |

Runtime logs: results.log contains versions, full bodies, hashes,
PC32 and GOTPCREL records and decoded destinations. The earlier
comparisons run first. Count only the four rows after the arguments
heading here. Two vector operands and the decimal pairs 00 through 99
match directly (232 bytes). At 0x167fdbe the index is masked to two bits.
The four signed offsets based at 0x46d78c yield pad-relative targets
876, 913, 917 and 876 in both links and the capture.

Test results: Two probe rebuilds agreed. 1350/1380 bytes equal directly,
1348/1348 outside the listed fields. All four bodies require relocation
checks. All 1380 single-byte code perturbations and 248 table perturbations
were rejected, including displacements and the duplicated switch entry.

## Limits

These are shared dependencies already covered by foundation and sysroot
work. The first two are registered as twins. Their direct linked bindings
can supplement that evidence without adding bytes. No gate requested.
The count and integral padding helpers have checked bindings only.
Dynamic formatter writes, runtime output and storage identity remain open.
Next distinguish the live directory failure from a rejected copy source.
