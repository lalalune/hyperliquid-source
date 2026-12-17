# RE-010 #3914 — Shared return of the tag 95 destructor

Linux x86-64 node #115 l1-shared, rust-core dependency candidate
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 59bbc3fbdea3afc079c7ffc6301c309b48325950.

## Evidence

Change types: non-ui

Proof of change: From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-shared-return/check.sh`.
Use the cached locked allocator build from sibling tag95-codegen
and the same license references. Only compiler and static checks run.
Runtime logs: offline.log records versions, inputs, duplicate object
hashes, ELF FDEs, dispatch xref, slot relocation and full disassembly.
Text file offsets equal VA minus 4096. See tag95-tracker for dispatch
slot 75 leading to 0x53dbf19 and its tail jump at 0x53dbf24.

## Implementation and comparison

Test results: The two-unit tag95-payload-drain build previously had
59 raw and 63 placed matches. It branches to a duplicate return at
+0x75. Keeping the same Rust and disabling LLVM tail duplication on
the final ThinLTO build gives one shared return at +0xba. Both builds
of that variant agree. Across [0x53dc0b0,0x53dc16b) 179/187 bytes
match raw and 187/187 after resolving the two ELF fields. Every
single-offset bit flip fails equality. No masks. The older comparator
correctly rejected this new build because it asserted inequality.

Controller candidate in candidate.json with compiler.hex at offset
zero and placed.hex derived solely by writing destination minus field
VA minus four to GOTPCREL +0x75 and PLT32 +0xa7. Destinations are
target-derived. The allocator slot 0x64df4a0 points to 0x635de30.
The iterator call goes to 0x51dcbd0, already covered independently
by node115-w20-sysroot-mono-51dcbd0. The drop glue specializes core
for the reconstructed Payload. Follow existing drop_in_place attribution
to rust-core without first-party credit. No gate or global edits.

The flag is a reproducing setting, not evidence of original build
options. The local iterator still differs (157/938 placed in exploratory
replay). No allocator identity, full tracker or live panic claim.
Next compare actual release order on native mismatches through the
caller against the static target loop.
