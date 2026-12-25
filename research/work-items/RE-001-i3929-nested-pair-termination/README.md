# What explains the second termination call?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2dfa400 the ordinary path passes offsets 80 and 120
to distinct helpers before a tail jump with the base.
The first landing path skips the +120 call and joins the
base cleanup at +57. The other path runs both steps.

Putting both guards in one function gave 79 bytes with
one termination call. Moving the +120 guard into the
inlined scope of the +80 call gives 85 bytes including
two separate calls through 0x64df4c0. Guard placement
is a compiler witness. The sizes of the three objects
remain open. Check their initializers in the parent.

Run python3 research/work-items/RE-001-i3929-nested-pair-termination/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 57/85 raw, 53/53 fixed, 8 placements
and 85 mutations. No captured code runs.
