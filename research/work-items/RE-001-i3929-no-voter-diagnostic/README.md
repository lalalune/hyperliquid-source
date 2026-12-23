# Do the two nonreturning entries report different uninhabited types?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Nine calls reach one entry and three reach the other.
The two literal addresses differ, but each selects exactly
75 bytes spelling the same NoVoter diagnostic. The indirect
call at each end uses the same slot. Its destination first
turns the incoming length into twice that value plus one.

The model reproduces the message handoff to a nonreturning
function. This identifies a diagnostic path only and does
not infer whether any live configuration reaches it.

Run python3 research/work-items/RE-001-i3929-no-voter-diagnostic/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 22/38 raw, 22/22 fixed, 4 placements
and 38 mutations. No captured code runs.
