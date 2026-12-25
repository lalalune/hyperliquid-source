# Does the first skip advance the row or enter the second pair?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The loop visits capacities at 192 and 96, then at 488 and
392. The two pairs are 296 bytes apart. The first tag at
56 can bypass the release at 96 but still enters the check
at 488. The second tag at 352 can bypass the final release
and advance the cursor by 648.

All four buffers use the same sentinel and scale capacity
by 32. A slice drop with two independent guards reproduces
the loop. The empty slice returns before reading any field.
Opaque byte ranges preserve offsets without assigning
meaning to the unobserved parts of each row.

Run python3 research/work-items/RE-001-i3929-paired-row-guards/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 248/252 raw, 248/248 fixed, 1 placements
and 252 mutations. No captured code runs.
