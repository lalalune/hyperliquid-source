# How does the child recover the callback table from the forwarded word?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

A relative slot identifies the wrapper. Only tag six
loads the word at +8 and passes its value in rdi. The
child tests the low two bits of that value. On tag one
it subtracts one, reading data at the adjusted address
and the table eight bytes later.

The first table word is optional. A null value skips
the indirect call but still reaches the size read at
table offset eight. The probe treats the child as opaque
and checks its instructions independently. No child
bytes enter the wrapper comparison.

Run python3 research/work-items/RE-001-i3929-six-tag-value-dispatch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 11/15 raw, 11/11 fixed, 1 placements
and 15 mutations. No captured code runs.
