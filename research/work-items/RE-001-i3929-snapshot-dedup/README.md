# Snapshot choice in a sorted iterator

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core.

Run `python3 research/work-items/RE-001-i3929-snapshot-dedup/verify.py`
with Capstone and Rust 1.95.0 including the Linux target at the root.
Use --emit to regenerate. Compile the Choice layout from the
[snapshot probe](../RE-001-node115-snapshot-row-drops/) in the
[map library](../RE-001-node115-alt-l1map-library/) construction harness
using jem_abi. Only the outer guard layout is inferred.

Within 0x1cde9f0 the call at 0x1cdf1c2 reaches 0x282b7e0. The calls
at 0x1cdf6a2 and 0x1cdf6ba reach 0x1c5e2e0. Then 0x1cdf6c7 reaches
0x1c58ed0, which combines those targets for the iterator at +80 and
pending value at +24. The reduced enum fails at +10 with the same
five placements. Only 0x1c58ed0 counts. 76/91 raw, 71/71 fixed.
Test one mutation at each byte.
