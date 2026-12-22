# Does a surviving first count suppress the second release?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call at +12974 in 0x29a6b90 passes rsp + 5152 to
0x29eed20. The first atomic decrement uses the pointer at
+304. A surviving count jumps to instruction +36. The
last count calls 0x5be3ec0 via slot 0x64e6cd8 and restores
the original argument before joining at the same load.

That load uses +520 relative to the original object. Its
last-count branch forwards the field address to 0x5bd46e0
via 0x64e6e78. The [probe](probe.rs) uses two release
operations with opaque intervening storage. Neither
pointee type follows from the displacement. Next trace
the two stores into this stack object.

Run python3 research/work-items/RE-001-i3929-distant-count-join/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 57/65 raw, 57/57 fixed, 2 placements
and 65 mutations. No captured code runs.
