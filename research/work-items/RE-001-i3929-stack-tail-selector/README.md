# Which stack write accounts for the empty tail?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Both parents write three at rsp+112 and later read the
three words starting there. They subtract three just as
the out-of-line cleanups do. Calls at 0x35c9c38 and
0x3b87bda pass rsp+48, placing that write at offset 64.
The verifier checks these instructions in both parents.
Only the two cleanup bodies count toward coverage.

At 0x36ce220 and 0x3cee850 the initialized tag skips
both releases. Tags zero and one use +72 as a capacity,
while five uses +80 as a table pointer. Two also returns.
The model leaves the prefix opaque and does not assume
the initialized value survives intervening calls. Follow
writes through the stack alias to identify live variants.

Run python3 research/work-items/RE-001-i3929-stack-tail-selector/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 356/388 raw, 356/356 fixed, 8 placements
and 388 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
