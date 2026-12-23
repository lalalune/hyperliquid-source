# How are vault summaries released if child traversal unwinds?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Vec element cleanup | Direct callers checked | Tree step | Unwind record drop |
| --- | --- | --- | --- |
| 0x23297e0 | 8 | 0x2447f90 | 0x230f770 |
| 0x5b4d2c0 | 1 | 0x51dc470 | 0x5b23760 |

Each body reads the vector length at +16 and uses a 120-byte stride.
The name capacity and pointer are at record offsets 32 and 40.
Relationship tags below two skip the tree. The parent path initializes
both iterator endpoints from the root and loops at the call at +230.
If this unwinds, the landing path advances by 120 and invokes the
single-record destructor at +284 before resuming the unwind.
Changing the comparison threshold to one fails at byte 139.

The [probe](probe.rs) adapts the [existing record layout](../../../src/node115-info-vault-summaries-select/l/src/lib.rs).
The [earlier packet](../RE-007-i3916-info-vault-summaries-select/README.md)
covers the individual record drops. The tree step and sized free
are compile-only interfaces. Only the two Vec drop bodies receive
credit. The compiler initially duplicated the step and produced 324
bytes. Limiting loop rotation to two header instructions yielded 308.
Next identify the caller responsible for the outer buffer release.

Run python3 research/work-items/RE-001-i3929-vault-vector-cleanup/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units
and inline threshold 450. [Records](records.json) show 580/616 raw,
576/576 fixed, ten placements, nine callers and 616 mutations.
No captured code runs.
