# RE-009 #3910 storage | Restore copy failure dispatch

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 586a272010e361f7cc351bcfd5b1a960fadc7a45. Independent Rust
probe with the installed rustc 1.95.0 core library. Static ELF VAs throughout.

## Evidence

Change types: non-ui

Proof of change: The prior restore model propagated ordinary IO failures
with no distinction between caller locations. The target takes the nonzero
return from each helper into a cold Result::unwrap panic. Within the
0x44681e0..0x4468b62 FDE the four call sites resolve as follows.

| Call | Helper | Error block | Location in db/src/db_home.rs |
| --- | --- | --- | --- |
| 4468379 | 15028f0 | 446887c | 291:88 |
| 4468700 | 15028f0 | 446887c | 291:88 |
| 44684dc | 15028f0 | 44688e6 | 302:106 |
| 446860a | 1505de0 | 4468950 | 310:34 |

The first two are the live tree in the two modes. Backup and sidecar
have separate locations. Each block takes the address of the saved RAX,
supplies 43 bytes from 0x7d3212 and passes the location in R8. The Debug
table at 0x648c5d8 has size and alignment 8. Slot +24 points at 0x1457040
which dereferences the error and jumps via 0x64dfc18 to 0x14566a0.
0x64df6a0 resolves to unwrap_failed. Its two formatters and six-byte
template join the unwrap message and dynamic Debug output with a colon
and space. The original location flows through to panic_fmt.

## Reproduce

From repository root run
`bash research/work-items/RE-009-second-checkpoint-copy-115/restore-unwrapping/replay.sh`.
No target or probe execution. Transient builds under work/.
Runtime logs: comparison.log includes versions, both sides' bytes,
relocations, destinations, location records and branch disassembly.
Test results: two optimized builds gave identical reports, also reproduced
in a second invocation. All 161 single-byte low-bit mutations and 184
branch/operand mutations rejected. The latter count includes both live paths.

## Implementation and comparison

Complete target FDEs against linked symbol sizes. Only four-byte emitted
PC32 and GOTPCREL fields masked, with both destinations checked separately.

| VA | Function | Raw equal | Mask offsets |
| --- | --- | --- | --- |
| 1680c30 | unwrap_failed | 71/82 | 35,54,65,78 |
| 1687590 | str Display | 15/19 | 15 |
| 1687260 | dyn Debug | 16/16 | none |
| 1680e80 | panic_fmt | 40/44 | 40 |

142/161 raw, 137/137 outside masks. All four already registered under
foundation. No new window or gate requested. No restore-body match,
error-renderer identity, terminal pad/unwind body or runtime panic claim.
Next expose the distinct fatal sites in the offline Rust replay while
preserving original IO errors and ignored publication results.
