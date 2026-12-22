# Which remaining elements bypass the helper?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Six calls from three functions reach 0x3d62d60. The
cursor and end at +8 and +24 bound the remaining range.
The tests at +77 and +201 compare a 16 bit tag with 418.
Equality goes straight to the next 112 byte element.
The other path passes the current element to 0x3d57b80.

Both allocation releases use the base and capacity,
independent of the cursor. The [probe](probe.rs) uses
IntoIter with a conditional element destructor, leaving
the tag meaning open. Next follow the producer of 418.

Run python3 research/work-items/RE-001-i3929-skip-tag-iterator/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 201/225 raw, 201/201 fixed, 6 placements
and 225 mutations. No captured code runs.
