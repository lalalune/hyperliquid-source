# Can the allocation be released before the untouched rows?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The owner at 0x23020f0 saves the base on the stack and
capacity in r12. Its ordinary loop checks the optional
suffix at +24 before the prefix. A failed suffix still
requires the prefix at 0x22fdb10. The landing path then
advances 432 bytes to process remaining rows at 0x230ca00.

Only after that loop does the code reload the saved base
and release capacity times 432 bytes. Both paths use that
same size. The model assumes initialized rows up to length
and unique storage. Check the producer for how it maintains
the optional suffix when initialization stops early.

Run python3 research/work-items/RE-001-i3929-row-array-owner/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 190/223 raw, 187/187 fixed, 9 placements
and 223 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
