# What does tag nine guarantee about the returned bytes?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

A zero count bypasses the reader and writes only 3 at +16
and 9 at +0. It leaves the word at +8 untouched. Otherwise
the count at +8 of the input is decremented before calling
the reader through the input's first word.

A returned nine forwards a packed word and byte at +8
before setting the output tag. Other tags forward the whole
32-byte record, including the spans +1..+8 and +17..+32.
The overlap of the machine stores inside each span is
consistent with copying seven and fifteen bytes.

The Rust probe assumes disjoint writable output and input,
and a fully initialized result from the opaque callee. It
models the observable writes without interpreting the
payload or reading untouched output.

Run python3 research/work-items/RE-001-i3929-counted-reader-payload/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 262/270 raw, 262/262 fixed, 2 placements
and 270 mutations. No captured code runs.
