# Which value is passed to the landing helper before the label is published?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The dynamic entry initializes four words (0,8,0,0) at the
stack base before requesting three bytes. The immediate
stores spell vtg. On success the first three output words
describe that allocation. The next 32 bytes come from the
stack in two 16-byte transfers.

On unwind the stack address goes to 0x458d500. The probe
models that helper as an opaque destructor and assumes an
aligned writable output. It establishes the order of the
transfers without identifying the four-word type.

Run python3 research/work-items/RE-001-i3929-body-before-short-label/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 127/146 raw, 126/126 fixed, 5 placements
and 146 mutations. No captured code runs.
