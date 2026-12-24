# Which nodes does the unwind guard still own?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x4592030 the successor at node+24 replaces the head.
Either its back link at +32 or the old tail is cleared.
The loop keeps a running length and writes it to list+16
before passing the detached node to 0x3da66a0.

If that call unwinds, the landing path releases the buffer
when capacity is nonzero, then the 40-byte node, then calls
0x45339a0 with the updated list. Both paths scale capacity
by 56. A guard over the shortened list accounts for this
ordering. The model assumes valid links and an accurate
initial length. Both direct helpers are opaque. Inspect
0x45339a0 to establish how it handles the remainder.

Run python3 research/work-items/RE-001-i3929-detached-node-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 186/214 raw, 186/186 fixed, 7 placements
and 214 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
