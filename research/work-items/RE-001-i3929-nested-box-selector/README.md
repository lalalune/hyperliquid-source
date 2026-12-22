# How do two tags select between buffer and dynamic cleanup?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Five direct calls reach 0x36cdc50, 0x36d3150 and 0x3cedba0.
All three first subtract three, selecting one on unsigned
underflow. A zero result exits. A result of one leads to
a second test of the original low word against two. That
case exits too, while the two lower tags release a buffer.

The remaining path loads a table, calls its first slot
when present and reads size and alignment at +8 and +16
on both return and unwind. The [probe](probe.rs) models
the alternatives with two manually dropped strings and a
boxed trait object. Their names and concrete types remain
open. Next trace which callers construct the dynamic arm.

Run python3 research/work-items/RE-001-i3929-nested-box-selector/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 531/579 raw, 531/531 fixed, 12 placements
and 579 mutations. No captured code runs.
