# Which count can be decremented without the lock prefix?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x4355430 the word at +592 points to the count
decremented with a lock prefix. The word at +952 leads
to an ordinary decrement. Different slow paths handle
the last reference in each case.

The latter count is adjacent to a buffer at +928. Cleanup
can hand the whole pair to 0x43560d0. The buffer at +960
remains separate. Both size tests are signed on both paths.
The model assumes exclusive access to the local count and
valid storage for positive sizes. Trace the two constructors
to check those assumptions before inferring source types.

Run python3 research/work-items/RE-001-i3929-atomic-before-local/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 239/287 raw, 235/235 fixed, 13 placements
and 287 mutations. No captured code runs.
