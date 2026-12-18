# RE-001 #11355 · Current copy owners

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
On c873099191, three former strict and 36 former differing-callee copies
remain as prior candidates of independently placed functions. Every one
matches the owning function's start, end and target digest. None is a
second live placement. Eight entries already have the owners used by the
latest search. Reverting all ownership moves before comparing them would
incorrectly change two L1 entries at 0x3685130 and 0x3686090 and six EVM
entries at 0x43cb480, 0x43cb920, 0x43cbbf0, 0x43cc010, 0x43cc390 and
0x43cc910 back to block execution.

The Bridge2 serializer at 0x3c6f090 retained its ID when the independent
56-byte-entry L1Map build replaced the anonymous candidate. Its 219
compiler bytes are identical to the earlier comparison. Verify both source
files, the complete target FDE, the one PLT32 at +206, and the signed call
to 0x4193a90. The 215 bytes outside that field must match. Key and value
semantics remain open.

The active set must exactly match the packet after accounting for
supersessions. Each retained candidate must agree with its owner on the
target range and hash. A prior candidate cannot count as a separate active
copy. No registry or progress change. Counts in offline.log are for this
specific replay and may change after a new search.

Reproduce from the checkout root with
`python3 -B tools/run_tests.py --only test_exact_copy_registration_115.py`.
The original target comparisons still reject modified instructions and
shifted call targets. No captured executable was run.
