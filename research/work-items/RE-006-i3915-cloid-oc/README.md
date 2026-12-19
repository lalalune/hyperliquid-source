# Client order ID tracker row

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [cloid_tracker writer](../RE-006-i3915-order-pretty/) passes
user_trackers to 0x465fe10 at 0x434e136. The call at 0x466014d
reaches 0x434e7d0. This child passes o to 0x4645c90 and c to
0x464e050. Both helpers shift by five for 32-byte elements.

Run `python3 research/work-items/RE-006-i3915-cloid-oc/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Build a temporary [gm probe](../RE-001-node115-priority-gm/)
with the [tracker allocator](../RE-006-i3915-tracker-writers/probe.rs)
and two 32-byte element models. C layout plus 32 skipped bytes
places c at +56. The padding models the field distance only.
Original container types, the skipped region and field meanings
remain unknown. The follower control 0x44a6f30 differs at +129.

523/573 raw, 517/517 fixed. Check all 14 placements, both compiler
literals and both panic locations. Test one bit flip per byte.
Only 0x434e7d0 receives credit.
