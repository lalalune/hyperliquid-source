# Does an empty inner vector bypass its own capacity check?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The outer iterator counts remaining 32-byte entries using
the difference between its current and end pointers. Each
entry carries a vector at offset eight. Zero length skips
the 632-byte row loop but still reaches the inner capacity
load. Four possible buffer releases precede that load when
rows are present.

An empty outer span goes to a different capacity load in
the iterator itself. This final deallocation uses the
original base and multiplies by 32. Only the observed
vector fields are modeled inside the otherwise opaque row.

Run python3 research/work-items/RE-001-i3929-nested-entry-span/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 407/415 raw, 407/407 fixed, 2 placements
and 415 mutations. No captured code runs.
