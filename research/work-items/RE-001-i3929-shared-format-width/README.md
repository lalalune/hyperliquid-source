# Does the third argument describe the output length directly?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Three distinct entries dereference their first argument,
preserve the second and forward one in edx. The common
child saves this argument in ebp. Its final width
calculation uses the low byte times two plus 40. The
nonzero path selects rsp+14 instead of rsp+16, so these
entries request 42 bytes at the final sink call.

Two entries have incoming relative slots. The third is
bound by its indexed extent and common outgoing target.
Only the three entry bodies contribute to this comparison.

This packet registers only 0x4529c60 and 0x5bd97f0.
0x26a0fd0 is already registered by
research/byte-windows/dep-rust-core-02.json.
It stays here as a checked comparison without a record.

Run python3 research/work-items/RE-001-i3929-shared-format-width/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 18/26 raw, 18/18 fixed, 2 placements
and 26 mutations. No captured code runs.
