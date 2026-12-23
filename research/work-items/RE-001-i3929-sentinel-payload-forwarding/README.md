# Which first-stage result bypasses the second call?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The comparison subtracts the first returned word from zero.
Only the minimum signed word overflows. On that path the
wrapper copies the 32 bytes at +8 into the output before
writing the sentinel at offset zero. All other values take
the second call with the original stack result and destination.
Both paths return the saved destination.

One Rust layout models the 120-byte temporary and a 40-byte
output. Each entry has its own caller and pair of resolved
callees. The two callees remain opaque. The layout does
not establish the type or meaning of the payload.

This packet registers only 0x5918260 and 0x5918400.
The other entries, 0x23fade0, 0x23faf80,
0x38d03a0 and 0x38d0540, are already registered by
research/byte-windows/fp-orderbook.json.
They stay here as a checked comparison without a record.

Run python3 research/work-items/RE-001-i3929-sentinel-payload-forwarding/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 152/168 raw, 152/152 fixed, 4 placements
and 168 mutations. No captured code runs.
