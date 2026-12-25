# Which flag is cleared when state three cleanup unwinds?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Caller | State offset | Flag offset | State three helper |
| --- | --- | --- | --- | --- |
| 0x2ca9ec0 | 0x2cc1120 | 0x8db | 0x8dc | 0x2c845c0 |
| 0x5a5a510 | 0x5a64aa0 | 0x8db | 0x8dc | 0x5a3d030 |
| 0x5a44a10 | 0x5a60a50 | 0xb82 | 0xb81 | 0x5a41860 |

Each caller also calls the state three helper independently.
In the first pair the helper receives offset 480 and the
flag immediately follows the state. The stores at +35 and
+99 clear it on return and unwind. In the last entry the
helper receives offset 1448. The flag precedes the state
and is cleared at +32 and +53. State zero drops two fields
in the first pair and tail jumps for one field in the last.

The [probe](probe.rs) uses an explicit byte guard and opaque
payloads. Helper internals and the application meaning of the
state remain open. Next trace the flag writes before cleanup.

Run python3 research/work-items/RE-001-i3929-state-three-flag/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. The same
source builds twice. The first pair uses default branch folding.
For the last entry disabling branch folding keeps a separate pop
and return which otherwise disappear.
[Records](records.json) show 240/296 raw, 236/236 fixed, 15 placements
and 296 mutations. No captured code runs.
