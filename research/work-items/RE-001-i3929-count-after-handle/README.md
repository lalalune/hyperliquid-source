# Which releases survive a failure in the first helper?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x2d275d0 calls 0x2e04380 at +273. The wrapper loads the
word at offset 0x450 and calls 0x2e02d90. Both normal
execution and unwind reload the next word at 0x458 and
decrement the pointed-to count at +26 and +75. A last
reference takes the slow path through slot 0x64e76f8.
Its relative relocation points to 0x5a8c0f0.

The base helper 0x2df7710 is a tail jump at +55 and a call
at +97. An exception in normal slow release reaches base
cleanup without repeating the decrement.

The [probe](probe.rs) uses nested guards to retain this
order. A single count guard with automatic base release
produced two panic calls. The helpers are external and
the memory order is a source choice. Next trace construction
of the handle at 0x450.

Run python3 research/work-items/RE-001-i3929-count-after-handle/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 88/116 raw, 88/88 fixed, seven placements
and 116 mutations. No captured code runs.
