# Do normal and unwind cleanup agree on the inner map layout?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Slice drop | Direct calls checked | Tree step | Unwind item |
| --- | --- | --- | --- |
| 0x24b6520 | 44 | 0x2444fa0 | 0x24b5f90 |
| 0x45363d0 | 44 | 0x39077c0 | 0x4535e80 |
| 0x57e53d0 | 35 | 0x51e06d0 | 0x57e4e70 |

Outer rows advance by 80. At offset 24 the minimum signed word
selects the tree. The ring path multiplies capacity by 40 with a
shift by three at +182 and a fivefold LEA at +186. The tree loop
calls at +230. Cleanup after an unwind calls the item drop at +284.
Each [previously studied item](../RE-001-node115-foundation-l1map-drop-variants/README.md)
uses the same multiplication at +87 and +91 and calls its own
slice's tree step at +150. Halving the stride fails at +185.

The [probe](probe.rs) models the ring with a VecDeque and the
iterator with two endpoints and a remaining count. The tree step
and sized free are compile-only external interfaces. The other
row fields remain opaque. Only the three slice drops receive
credit. Next check the ownership of both 24-byte outer fields.

Run python3 research/work-items/RE-001-i3929-ring-tree-slices/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 867/924 raw, 864/864 fixed, 15 placements,
123 direct calls and 924 mutations. No captured code runs.
