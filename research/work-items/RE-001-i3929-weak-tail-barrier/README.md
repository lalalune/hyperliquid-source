# Which cleanup runs before the 752 byte allocation can be freed?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Slot 0x64e7240 references 0x5a8b840. The first payload release
uses the pointer at +24, reaching 0x5a8baa0 on the last count.
The next call takes +32 through a slot for 0x15516f0.
Both its return and its unwind path pass +72 to 0x5a39fb0.

The two weak decrements at +52 and +113 use allocation
offset eight. Each follows a check against the all-ones
pointer and gates a 752 byte free. The [probe](probe.rs)
uses Arc to generate that outer cleanup and models the
payload helpers as opaque. The intervening 40 bytes are a
layout constraint. Next identify their initializer.

Run python3 research/work-items/RE-001-i3929-weak-tail-barrier/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 124/150 raw, 118/118 fixed, 8 placements
and 150 mutations. No captured code runs.
