# What follows the two 16-byte-stride vector releases?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +1612 in 0x3695880 the argument comes from stack slot +112.
The call at +1617 reaches 0x36df160. The first two capacity
loads at offsets 0 and 24 lead to shifts by four. The word at
offset 48 has three cases.

* Negation overflows for 0x8000000000000000. The branch at +69
  leads to tree setup and the loop calling 0x3905a40 at +230.
* 0x8000000000000001 and zero reach the same epilogue at +243.
* The remaining valid capacities scale by 32. All three release
  sites resolve to slot 0x64df4a0.

An Option probe tested the empty sentinel first. The [probe](probe.rs)
uses an explicit tag and uninitialized payload storage with a cold
tree arm to reproduce the observed order. It assumes a valid tree
payload or a valid nonempty allocation of the stated capacity when
those cases are active. The tree step is external. The concrete
source type remains open. Next check construction of the empty state.

Run python3 research/work-items/RE-001-i3929-dual-vector-tags/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two,
with constant hoisting disabled.
[Records](records.json) show 236/251 raw, 235/235 fixed, four placements
and 251 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
