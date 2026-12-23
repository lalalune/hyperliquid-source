# Why does the remaining span shift by three for a 40-byte entry?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The initial shift converts an aligned byte span to words.
For a valid iterator the word count is a multiple of five.
The following multiply recovers the number of entries.
The body independently forms five times the index and
uses it with scale eight to read the inner vector length.

The inner row loop advances by 648 after two independent
tag checks. The vector capacity uses this same factor
while the final outer release shifts by three and adds
four more copies. This establishes the allocation sizes
without giving a type to the first sixteen entry bytes.

Run python3 research/work-items/RE-001-i3929-forty-byte-entry-index/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 438/446 raw, 438/438 fixed, 2 placements
and 446 mutations. No captured code runs.
