# Does the tag at offset 64 suppress both buffer drops?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The end minus start count controls the loop. Equal bounds
return before the allocator slot is read. Otherwise the
first pointer is at base plus start times 304 plus 208.
The buffer at +200 is checked before reading the tag.
A tag of two bypasses only the second buffer at +104.

Both capacities skip the high-bit sentinel and zero.
Both release paths scale by 32 and share a cached function.
The probe assumes an ordered in-bounds subrange and models
only the active fields. It leaves the parent allocation
with the caller.

Run python3 research/work-items/RE-001-i3929-subrange-buffer-order/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 153/157 raw, 153/153 fixed, 1 placements
and 157 mutations. No captured code runs.
