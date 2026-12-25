# When can the callback run relative to the two decrements?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x4c2bcd0 a nonzero byte and a live handle at +32
lead to the decrement at object offset 496. Only the
last count reaches 0x581b8c0 and the retry loop that
sets bit one at +272. An old value of zero admits the
take from +256 and +264. The exchange resets +272
before the indirect call through table offset eight.

The count at the object base is separate. Both normal
and exceptional paths decrement it and use 0x64e5b80
for the last count. The probe assumes valid live storage
and exclusive callback access on the successful path.
It does not establish the source memory ordering. Check
the producer of the callback pair for that contract.

Run python3 research/work-items/RE-001-i3929-callback-after-reset/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 178/197 raw, 177/177 fixed, 5 placements
and 197 mutations. No captured code runs.
