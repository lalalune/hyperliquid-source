# RE-010 #3914 — Resolve the native iterator comparison's error calls

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 28ee43aaab17e015b00ebd0a812977f5257e7f88. The tag95-native
packet left four compiler error calls and four data references open.

## Evidence

Change types: non-ui

Proof of change: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-native-edges/check.sh`.
Runtime logs: offline.log contains versions, input and output hashes,
target FDEs, RELATIVE rows, raw location records and path, compiler
hex and JSON placement fields. Static only. Text file offsets are ELF
VA minus 4096, location records VA minus 8192, path offset equals VA.

The native module's same symbol directly references two compiler
location sections with absolute relocations to the same path. Both
24-byte records agree before relocation, including length, line and
column. The target has RELATIVE addend 0x43a956 for each path field.
All 95 referenced bytes agree. Three calls use 534:47 and one uses
161:36. Each compiler GOTPCREL names core::option::unwrap_failed.
The target slot 0x64df830 resolves to 0x1680c10, which passes the
43-byte Option message through 0x64df730 to 0x1680e60. Both complete
linked sysroot bodies were rechecked against the catalogue. They
remain rust-core dependency evidence. Panic handling beyond that
second function is outside this comparison.

## Implementation and comparison

Test results: Duplicate optimized objects agree with the previous
compiler body. Target [0x4e55ff0,0x4e56693) remains 1699 bytes vs
1619. For the error blocks alone align both ends at 0x4e56693,
giving hypothetical source base 0x4e56040. Apply the eight actual
PC32 and GOTPCREL fields as destination minus field VA minus four.
No masks. [0x4e56653,0x4e56693) at source +0x613 matches 32/64
raw and 64/64 placed, including both short jumps and four traps.
Placement uses observed target slots. No whole-body match or
registration proposed.

All six incoming branches agree in condition and destination order.
Reuse the sibling tag95-records evaluator with only the starting PC
changed for the compiler image. Both complete instruction streams
agree on 2387 outcomes, including 149 first error calls. Coverage
383/398 target and 375/387 compiler instructions. Synthetic malformed
states are decoded statically, never constructed as Rust references.
Eight field flips, six location changes and four conditional inversions
were detected. No gate requested. Next isolate the divergent tree
descent and right cursor allocation before the shared error blocks.
