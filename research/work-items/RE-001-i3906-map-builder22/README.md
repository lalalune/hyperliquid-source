# RE-001 / #3906 — Map storage after 22-byte row compaction

Linux x86-64 node #115, foundation, 3b0a9ae6b0. SHA-256 in records.json.
ELF virtual addresses. Following the 22-byte loop isolated in #12552,
does its caller use the post-compaction length for the storage decision?

At 0x369901b the caller passes output at rsp+200 and input at rsp+8.
The 412-byte builder initializes a vector and copies three 16-byte chunks
for the call at 0x3c6d4c9. The callee 0x3d9dda0 reads these chunks back.
The gather adapter preserves this boundary and possible unwind. It does
not model the projection. Its behavior remains open.

The probe separates the stable ordering helper, following
RE-008-node115-state-row-order. The short sort reaches 0x436d780, and the
long sort uses the slot at 0x64e9170 resolving to 0x36ec7a0. The same build
also matches all 357 bytes of the keep-last callee at 0x3d9b280. Only the
builder is registered here. After the call at 0x3c6d500 the length is
reloaded and compared with 64. The larger arm forms the end pointer with
22 times that length and calls 0x3881c40. The other arm calls the deque
shrink helper at 0x4563bc0. Two payload bytes model the storage footprint
without identifying the original fields.

The emitted section matches 384/412 directly and 380/380 outside eight
compiler displacements. Rebuilding with a threshold of 63 changes only
byte 151 outside these fields. Each single-byte mutation must break the
comparison or redirect an operand. The allocator model follows
RE-001-i3906-nested-row32. No target or probe code executes.

From the root with Python 3.11+, Capstone 5, indexed node115 and Rust
1.95.0 with x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-001-i3906-map-builder22/verify.py
    PYTHONPATH=tests python3 -m unittest test_map_builder22_115
