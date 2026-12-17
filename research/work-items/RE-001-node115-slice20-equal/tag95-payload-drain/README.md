# RE-010 #3914 — Does native tag 95 cleanup publish the cursor before failure?

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8220acc29091cea0b2e419e60f9962a7479e9a91. The previous payload
packet checked decisions. The destructor probe stopped at its first
tree call. This compares the emitted callee of the actual native
retain_match and its drop glue, including transient failure state.

## Evidence

Change types: non-ui

Proof of change: From root run
`bash research/work-items/RE-001-node115-slice20-equal/tag95-payload-drain/check.sh`.
Requires the locked offline dependencies of sibling tag95-codegen.
Use its allocator license references. Only the independent fixtures
execute. ThinLTO binaries are compiler inputs for inspection only.

Runtime logs: offline.log gives tool versions, duplicate object hashes,
ELF FDEs, target and compiler hex, object sections, offsets, relocation
fields, differences, state stores and all counterexamples. ELF text
file offset is VA minus 4096, location VA minus 8192, path VA equals
file offset. The probe keeps separate drop, drain and next users live.
The same emitted dying_next symbol is reached by retain_match's inline
cleanup and by the separately emitted Payload drop glue. The latter
also has an incoming relocation in retain_match's unwind path. In #115
the mismatch dispatch reaches 0x53dc0b0 via 0x53dbf24 (tag95-tracker).
The direct call at 0x53dc156 goes to 0x51dcbd0.

## Implementation and comparison

Test results: With one codegen unit the emitted rust-alloc iterator
has 922 bytes vs 938. Place it at 0x51dcbe0 to line up the final
error calls. No aligned byte totals. With two units place at the
actual 0x51dcbd0. Equal length but 141/938 raw and 157/938 placed.
The first branch on zero remaining goes to +0x149 instead of +0xa9.
Both use the same eight field formulas, destination minus field VA
minus four. Four references use 0x64df4a0, two use 0x64df830, two
use 0x64a36e8 and 0x64a37a8. Both 24-byte location records and the
95 referenced bytes of navigate.rs agree (600:48 and 198:39).
Slots are target-derived. No masks. Drop glue at 0x53dc0b0 is
187 bytes, 35 raw and 39 placed matches with one unit, 59 and
63 with two. Both have the exact placed +0xa0 loop through return.

Reuse tag95-drain's static evaluator with only the compiler start
changed. Both variants agree on 337 ordered releases, 263 returns
and 179 error sites. One unit agrees on 431/442 full snapshots.
For zero-width chains of depths 1 through 11 with one remaining
entry, it leaves [0,root,height] in words 1..3 at 0x51dcf63.
The target stores [leaf,0,0] at 0x51dcd95 and 0x51dcd9c before
ascending. Redirecting the node store from +8 to +16 changes those
same eleven cases. Two units agree on all 442 snapshots. The
independent Rust step model also agrees on all 442. Each build
checks ten relocation flips, eight location flips and four release
size changes. See the final log for focused Rust tests.

## Limits

Synthetic impossible counts distinguish compiler behavior at the
first error call. No valid Rust input, live panic or allocator effect
is inferred from those cases. No claim about original build flags.
The existing node115-w20-sysroot-mono-51dcbd0 remains the exact
rust-alloc dependency candidate. No new registration or gate. Next
isolate the initial descent block order while retaining the two-unit
cursor stores and check the first-party caller independently.
