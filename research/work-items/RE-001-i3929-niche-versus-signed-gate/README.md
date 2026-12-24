# Why do the two paths test the same capacities differently?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x29e8ec0 negation followed by overflow and carry
branches skips the +928 buffer for the high-bit sentinel
and zero. The +960 buffer uses an explicit comparison
with the sentinel and a separate zero test. The landing
paths instead require signed positive capacities.

A pair of optional byte vectors reproduces the three
sequences. Their release decisions agree for the sentinel
and capacities from zero through isize::MAX. Other negative
values lie outside that model. Check writes to +928 and
+960 before relying on this domain in a decoder.

Run python3 research/work-items/RE-001-i3929-niche-versus-signed-gate/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 254/302 raw, 250/250 fixed, 13 placements
and 302 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
