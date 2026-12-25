# Where does the inner cleanup scope end?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a8c870 the overflow test on the word at +48 selects
between a call at +56 and a buffer with 16-byte elements.
The callback at +112 precedes two more releases at +136
and +176. The same offsets recur in the landing paths.

A flat Rust layout built to 252 bytes and lacked one
indirect termination call. Grouping the choice and callback
as an inner aggregate restores the six-byte call through
0x64df4c0 and the full 258-byte extent. Both outer releases
use 856 bytes. This distinguishes cleanup scopes but leaves
source type names open. Check constructors for the +48 tag.

Run python3 research/work-items/RE-001-i3929-inner-hook-landing/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 219/258 raw, 210/210 fixed, 12 placements
and 258 mutations. No captured code runs.
