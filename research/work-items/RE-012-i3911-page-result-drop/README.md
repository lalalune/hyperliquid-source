# When does a page result release its row pairs?

RE-012 / #3911 / transport / rust-core. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [snapshot page decoder](../RE-012-node115-transport-evm-decode/README.md)
left the result destructor unmatched. Its call at 0x26fffe3 passes RSP+0x48
to 0x26a8070. The [timed decoder](../RE-012-node115-timed-decode/README.md)
at 0x5860a90 instead passes RSP at 0x5860b97 to 0x57d6ee0.

In both bodies tag 18 selects the payload. Negating the capacity at +8
detects the absent sentinel by overflow. Otherwise the count at +24
controls a 32-byte walk. Each row contains two pointer/length pairs.
Each nonempty slice is freed separately. The outer vector uses capacity
times 32 even when the count is zero. The two allocator references
resolve through 0x64df4a0 to 0x635de30.

Tags below 15 and tag 16 return. Tag 17 in the model releases a byte
buffer. Tag 15 loads +16 and tail-jumps to 0x26ae520 or 0x57e1970.
The verifier checks both destinations against the existing std::io::Error
drop records and hashes. The non-inlined release function models that
boundary only. Its own body is not compared or credited. The success
layout uses an optional vector in a Result. This reproduces the guards
without establishing the original Rust enum names or the timed message type.

Two complete FDEs compare 384/402 raw and 378/378 outside six fields.
Each byte is flipped separately. The 378 ordinary changes break comparison
and the other 24 change a resolved destination. Static only. Next check
where 0x4e47570 writes the tag and the paired buffers.

Replay at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone and the pinned FDE index

    python3 research/work-items/RE-012-i3911-page-result-drop/verify.py
    PYTHONPATH=tests python3 -m unittest test_page_result_drop_115
