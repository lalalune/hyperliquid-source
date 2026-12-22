# Do cursor length, indexing and release agree on 64 bytes?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x34a9290 adds 64 before calling 0x3d621f0 at +14.
0x3d74450 calls the same target at +160 and +304. The
callee takes the end minus front distance and shifts it
right by six at +36. The index shift at +88 and capacity
shifts at +265 and +359 reverse the scale. The map is at
offset 24, leaving eight opaque trailing bytes.

The inner ring uses 48 bytes per entry. The saved item
wrapper and landing helper 0x3d544d0 both shift by four
and triple. Their step matches 0x3904b80 at +230 in the
cursor. Only the cursor enters the coverage shard.

The [probe](probe.rs) keeps the allocation guard separate
from the remaining slice. Traversal is external. Next
identify which field occupies the trailing word.

Run python3 research/work-items/RE-001-i3929-cursor-power64/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 357/385 raw, 357/357 fixed, seven placements
and 385 mutations. No captured code runs.
