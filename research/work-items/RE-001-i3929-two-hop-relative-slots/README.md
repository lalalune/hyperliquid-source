# Do the two six-byte entries reach the same implementation?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Masking the displacement leaves identical indirect jumps.
The incoming relative references identify two different
entries. Each outgoing RIP-relative operand names a slot,
which requires a second relative relocation to identify
the actual implementation.

The first destination preserves rdi and prepares two
stack pairs around two direct calls. The second reads a
signed 32-bit value and uses decimal grouping constants.
These different prefixes independently distinguish the
destinations. The forwarding model assigns no concrete
type to the preserved registers.

This packet registers only 0x1567a40.
0x17a6b40 is already registered by
research/byte-windows/dep-vendored-crates-01.json.
It stays here as a checked comparison without a record.

Run python3 research/work-items/RE-001-i3929-two-hop-relative-slots/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 2/6 raw, 2/2 fixed, 1 placement
and 6 mutations. No captured code runs.
