# Where do the two handle paths converge?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The jump at 0x2a93955 in 0x2a938c0 transfers to 0x2a92c60.
Tag two bypasses cleanup. The other two arms decrement
the selected count and use different slow slots on last
release. Both then pass +16 to 0x2abc7e0. The landing
path repeats this argument if a slow call fails.

The later buffer at +184 uses the count at +200 scaled
by 32. The earlier one at +120 uses unscaled capacity
at +112. The model assumes valid allocations and bounded
counts. The landing helper at 0x2abc870 is opaque. Check
it for the same buffer order before extending the model.

Run python3 research/work-items/RE-001-i3929-tail-entered-choice/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 143/176 raw, 140/140 fixed, 9 placements
and 176 mutations. No captured code runs.

Registry note (2026-12-23). RE-002-node115-hyper-h2-instances registers 0x2a92c60, so this packet's shard is empty.
verify.py still compares and records the function, requires the registered window to
have the same extent and target body, and adds no second window.
