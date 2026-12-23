# Which returned pointer owns the word cleared at offset 32?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Four direct calls reach the same entry. It dereferences
the first input and passes that handle to SSL_get_rbio.
The resulting pointer becomes the sole argument to
BIO_get_data. Only the second result is used as the base
for the eight-byte zero store.

The verifier resolves both dynamic symbol names from
the import relocations and string table. The model
assumes live pointers and leaves the application field
unnamed. It neither links nor invokes the accessors.

Run python3 research/work-items/RE-001-i3929-read-bio-state-reset/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 21/29 raw, 21/21 fixed, 2 placements
and 29 mutations. No captured code runs.
