# What separates the two calls using the Arc payload address?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Slot 0x64e7228 resolves to 0x5a8ea90. The call to
0x565bfc0 takes allocation offset 16. A nonzero handle
at +112 then releases one count with a last-reference
call through the slot for 0x5bc24b0. The next helper
0x5a48ab0 receives the saved address at +16 again.

If the first helper unwinds the handle test repeats.
Unwinding from the handle instead skips to the second
body call. Both weak releases use size 120. The
[probe](probe.rs) uses a niche-bearing placeholder to
obtain the field order. The body type is unknown.
Next trace initialization of the last word.

Run python3 research/work-items/RE-001-i3929-shared-handle-guard/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 152/182 raw, 146/146 fixed, 9 placements
and 182 mutations. No captured code runs.
