# RE-010 #3920 DEX name-record push and unwind cleanup

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision bc23df22c80eda4cd0c119546c76981b2f94d197.
Rust source from d88b82acaeec7ed8801f597c27959318deac9406.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). Run
`bash research/work-items/RE-010-node115-dex-disable-precedence/record-push/replay.sh`
from repository root. Only static ELF reads and offline compilation.
The allocator probe is compiled to an object and never linked or run.

Proof of change: No registered start at ELF VA 0x3d16b20 on base.
The call at 0x3c422f4 in the [validated metadata path](../metadata-rollback/README.md)
passes the vector and new 32-byte record. The FDE spans
[0x3d16b20,0x3d16b84), including the cleanup after ret. The probe imports
the actual registry Pdi and compiles the unchanged asset.rs module.
Default rustc 1.95.0 -O emits 103 bytes, including mov edx,1 for the
byte buffer alignment. The jemalloc interface uses log2 alignment flags,
yielding xor edx,edx. Both complete compiler outputs and hashes are in
[body.json](body.json). No truncation or alignment score for the former.

Test results: Two independent builds of each variant agree. The jemalloc
probe has 88/100 raw equal positions and 100/100 after placement. No
wildcards. Each four-byte PC-relative field is recomputed as binding
minus four minus field VA. All 100 per-byte bit flips and three shifted
bindings failed comparison. The dynamic ELF records and PLT disassembly
confirm the destinations. No target bytes enter the compiled candidate.

## Proposed coordinator registration

Allocate to dex-registry with dependency rust-alloc (generic vector push,
original type and source ownership uncertain). Use [append.hex](append.hex)
at byte offset 0, length 100. The jemalloc object in body.json provides
source and target digests, label and relocation records. Offsets 25 and
88 are GOTPCREL to 0x64e60f0 and 0x64df4a0 resolving to 0x43bbe20
(RawVec growth) and 0x635de30 (_rjem_sdallocx), both already represented
as dependencies in research/byte-windows.json. Offset 96 is PLT32 to
0x63f0a50, jumping via 0x64ee178 to external _Unwind_Resume@GCC_3.0.

Only this body is compared. The dynamic unwinder, LSDA, allocator build,
concrete original type, full validator and enclosing node remain open.
No full gate requested. Next trace the success context returned from
0x43099f0 into conversion at 0x421e9d0.
