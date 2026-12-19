# Does the tuple reader cleanup determine the map value type?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [registered sequence reader](../RE-001-node115-alt-serde-json-seq-tuples-w2)
at 0x1dd3840 has two exception paths. Each preserves RAX in RBX and
passes RSP+120 to 0x1da4230. The call at 0x1dd3c6f jumps over the
second cleanup at 0x1dd3c7e. Both paths rejoin at 0x1dd3c83 and
resume the saved exception at 0x63f0a50.

Using the [map result layout](../RE-001-node115-json-map-result-drops),
the map starts at +24. In the deque case a single shift at +126
multiplies capacity by 16. The error arm calls 0x1daeb80 and
releases 40 bytes. The tree case drains through 0x24465c0.
Only the complete cleanup at 0x1da4230 is registered.

With an eight-byte key, u64, [u64; 1], [u32; 2] and [u8; 8] values
produce identical 230-byte compiler bodies. Their tree iterator
symbols differ. The check compares the unplaced sections and the
field positions. It does not establish equivalent iterator bodies.
Increasing the value to [u8; 16] yields a 246-byte function.
This evidence supports the row width. Actual key and value types,
prefix contents and application meaning remain open.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu, Capstone
and the indexed binary.

    python3 research/work-items/RE-001-i3906-tuple-cleanup/verify.py
    PYTHONPATH=tests python3 -m unittest test_tuple_cleanup_115

The baseline has 213/230 raw matches and 210/210 outside five
compiler relocation fields. All five destinations are checked.
Changing one bit at each byte separately fails equality or binding.
The three equal alternatives and longer control receive no credit.
