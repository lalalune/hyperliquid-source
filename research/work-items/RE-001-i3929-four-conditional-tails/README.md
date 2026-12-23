# Which edge preserves the incoming object address?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Each function compares only the low four bytes at +8.
A mismatch jumps straight out of the function via the
conditional instruction. Equality moves the argument
forward sixteen bytes before a second external tail.
Each pair leads to different independently indexed entries.

The unplaced conditional displacement is zero. Its next
instruction offset is ten. The verifier checks that
unplaced edge and the actual resolved destination
separately. Neither opcode nor the field adjustment is
masked. The model assumes a valid aligned object and
does not infer either callee's source type.

Run python3 research/work-items/RE-001-i3929-four-conditional-tails/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 25/38 raw, 22/22 fixed, 4 placements
and 38 mutations. No captured code runs.
