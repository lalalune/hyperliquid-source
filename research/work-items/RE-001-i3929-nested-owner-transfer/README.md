# Does the tail transfer read the same state as its caller?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Four direct calls reach 0x5a4a380. State three at +10888
adds 3584 and jumps to 0x5a4a630. The first state load
there uses +7298 from that adjusted base. It therefore
tests +10882 in parent coordinates, six bytes earlier.

The outer zero branch checks three gates before reading
the states at +3536 and +3530. The two zero cases pass
+152 and +1272 to 0x5a41000. Two threes call on +2352
and clear +3529 even on unwind. The model leaves all
helper interiors opaque. The child read is checked as
context only. Trace how the two outer bytes are set.

Run python3 research/work-items/RE-001-i3929-nested-owner-transfer/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM branch folding is disabled to retain the separate return.
[Records](records.json) show 139/156 raw, 136/136 fixed, 5 placements
and 156 mutations. No captured code runs.
