# Where does the landing loop find the preceding gate?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at +336 and +358 in 0x5964590 reach 0x594de60.
A zero length in rsi skips all cleanup. The normal loop
tests the word at +8 within each 48 byte element and
passes +16 to 0x5956b80 for a nonzero word.

During unwind r12 already points at the next payload.
The test at +201 uses displacement minus eight. Both
loops therefore read the same relative field. The
[probe](probe.rs) consumes a boxed slice by value to
model the register arguments. The payload type remains
open. Next inspect the source of the gate at +8.

Run python3 research/work-items/RE-001-i3929-boxed-slice-offset/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 209/225 raw, 201/201 fixed, 6 placements
and 225 mutations. No captured code runs.

The window at 0x594de60 belongs to
[the broadcast receive packet](../RE-010-i3924-broadcast-recv/),
which reads the 48 byte element as a tokio broadcast slot. The check
requires that window to have the same extent and target digest, and
registers nothing itself.
