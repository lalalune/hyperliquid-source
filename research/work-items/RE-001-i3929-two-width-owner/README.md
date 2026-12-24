# Which selector permits a null pointer skip?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2de90e0 a nonzero outer byte exits immediately.
The inner comparison reads a full word at +8. The load
from +16 between that comparison and its branch supplies
both arms without changing the flags.

A zero inner word forwards the pointer to 0x2e02d90
without a local null test. Only the other arm checks it
before reading the table at +24. The probe uses a union
with explicit word selection. An ordinary inner enum
produced a narrower comparison in the trial build.
The direct helper contract remains open. Check whether
its producers can supply null.

Run python3 research/work-items/RE-001-i3929-two-width-owner/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 147/162 raw, 146/146 fixed, 4 placements
and 162 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
