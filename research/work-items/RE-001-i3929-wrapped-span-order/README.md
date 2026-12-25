# How does a wrapped range survive failure of the first span?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x230c870 tag two selects a ring with capacity at +8,
base at +16, head at +24 and length at +32. For a nonempty
range the head is reduced by at most one capacity. The
available suffix determines the split. The first call
uses base + 248 * start. A guard calls 0x24acd80 on the
prefix even when the suffix unwinds. Both allocation
exits scale the original capacity by 248.

The empty edge at +24 reaches +77. Rust clears esi then
r14d. The image clears r14d then esi. Both clear eax last
and join at +92. The writes affect distinct registers
and the final xor supplies the same flags. There is no
intervening read. The verifier checks both orders and
retains the three differing bytes in the comparison.
The next question is which compilation context changes
the order. The element type is unknown.

Run python3 research/work-items/RE-001-i3929-wrapped-span-order/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 196/227 raw, 192/195 fixed, 8 placements
and 227 mutations. No captured code runs.
