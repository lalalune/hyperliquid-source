# Which 324-byte body do the four vector guards call?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Eleven calls reach 0x2325340. Four come from 94-byte guards
at 0x22f9660, 0x2428150, 0x2774a80 and 0x2dd6de0. Each calls
at +7 and scales capacity by 16 then five at +24 and +70.
The [probe](probe.rs) retains both slice and vector drop glue.
Slice cleanup and Vec's Drop implementation have equal lengths.
The slice fails byte comparison. The vector reads its own length
and advances 80 bytes with the map at +24.

At +122 the ring path scales capacity by eight then five.
The landing call at +300 reaches 0x2311b10, where +22 repeats
that calculation. Its step at +150 agrees with the main loop's
call to 0x2444fa0 at +246. The guards and helper remain outside
this claim. The two 24-byte payloads are opaque. Next trace
which producer initializes the trailing bytes.

Run python3 research/work-items/RE-001-i3929-vector80-guard-fanin/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two.
The tree arm is cold and the step and allocator are external.
[Records](records.json) show 305/324 raw, 304/304 fixed, five placements
and 324 mutations. No captured code runs.
