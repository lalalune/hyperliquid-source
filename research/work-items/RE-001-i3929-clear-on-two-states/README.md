# When is the byte two positions after the state cleared?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x2aeaef0 +17171 and 0x2cb6500 +17146 call 0x2ac08b0
and 0x2ca4540 respectively. The state is at +33. Values
three and four pass +40 to different helpers, then converge
on a store of zero at +35. Each landing path repeats that
store before resuming. Zero instead releases a handle at
+24 via the slot for 0x5a8cdb0 and leaves the flag alone.

The [probe](probe.rs) uses scoped guards in both active
arms. The shared normal store is sensitive to LLVM tail
merging. Next identify which transition sets this flag.

Run python3 research/work-items/RE-001-i3929-clear-on-two-states/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM tail merge size is two.
[Records](records.json) show 164/196 raw, 156/156 fixed, 10 placements
and 196 mutations. No captured code runs.
