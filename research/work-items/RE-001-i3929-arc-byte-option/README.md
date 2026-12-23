# Why is one 64-byte Arc slow path five bytes longer?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Relative slot | Length | Nested cleanup |
| --- | --- | --- | --- |
| 0x457c3f0 | 0x64e6ec8 | 121 | 0x392e540 |
| 0x5a8e530 | 0x64ebc10 | 126 | 0x524ea80 |

The [probe](probe.rs) retains Arc drop glue for a vector and
an optional vector with the same trailing storage. At allocation
offset 16 the shorter path tests for zero. The longer one also
recognizes overflow on negation. Empty and absent both continue
at +33 and pass allocation offset 40 to the next helper.

The final weak decrement at allocation offset 8 and the size
64 release repeat on unwind in both bodies. The slot check
proves a stored reference. Dynamic callers and the trailing
payload types remain open. Next trace the slot consumers.

Run python3 research/work-items/RE-001-i3929-arc-byte-option/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 211/247 raw, 207/207 fixed, ten placements
and 247 mutations. No captured code runs.

The window at 0x5a8e530 belongs to
[an earlier packet](../RE-001-node115-alloc-arc-drop-slow-payloads/),
which built the same body first. The check requires that window to have
the same extent and target digest, and registers only 0x457c3f0.
