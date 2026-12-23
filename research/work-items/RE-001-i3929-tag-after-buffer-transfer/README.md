# When does the caller transfer the 32-byte payload to the result?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Before calling 0x46aae30 with leading argument one, the
routine saves the length and pointer from the first two
input words. On unwind it releases the saved allocation
only for a signed positive length, then resumes unwinding.

On success the upper half of the input goes to output+24
before the lower half goes to +8. The 32-bit return value
goes to +4 and tag 200 is written last. The Rust model uses
a guard to isolate ownership during the call and assumes
nonoverlapping aligned input and output. The meaning of
the tag and the callee's result remain open.

Run python3 research/work-items/RE-001-i3929-tag-after-buffer-transfer/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 101/113 raw, 101/101 fixed, 3 placements
and 113 mutations. No captured code runs.
