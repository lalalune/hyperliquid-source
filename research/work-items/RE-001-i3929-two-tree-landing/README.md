# Which tree fields remain live at each landing site?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Four calls reach 0x4df7d90 and three reach 0x4f33ea0.
The two bodies share the following sequence.

| Object offset | Normal path | Unwind evidence |
| --- | --- | --- |
| 0 | Ring of stride 24 or tree step 0x51ded00 | Remaining fields start at 32 |
| 32 | Step 0x51dc470 at +262 | +415 calls 0x5242510 |
| 56 | Same step at +374 | +434 calls 0x5242510 |
| 80 | +403 jumps to 0x5247710 | +446 calls 0x5247710 |

The shared helper at 0x5242510 calls 0x51dc470 at +118.
The two argument offsets explain why it can occur twice
during cleanup. The final helper takes the same field on
both exits. Neither helper is registered again.

The [probe](probe.rs) uses separate external steps for the
first map and the next two trees. A drop boundary represents
the last field. Its size and the tree payloads remain unknown.
Next trace initialization of the two middle fields.

Run python3 research/work-items/RE-001-i3929-two-tree-landing/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 864/930 raw, 850/850 fixed, 20 placements
and 930 mutations. No captured code runs.
