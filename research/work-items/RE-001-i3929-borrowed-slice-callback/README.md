# Which argument receives the sixteen-byte adjustment?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The parent places a borrowed address at stack offset
sixteen and the callback address at 24. It passes the
stack base as the argument list. The callback saves the
second incoming register and follows the first to a
pointer and length pair.

Only the data pointer advances by sixteen. The length is
forwarded unchanged in rdx and saved by the destination.
The original second input becomes the first outgoing
argument. The model assumes a valid data extent and
does not infer a source type for the prefix.

Run python3 research/work-items/RE-001-i3929-borrowed-slice-callback/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 22/26 raw, 22/22 fixed, 1 placements
and 26 mutations. No captured code runs.
