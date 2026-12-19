# The one-byte required f64 writer at 0x37bc3e0

RE-009 / #3923, ABCI by the function owners table, vendored-crates,
Linux x86-64 node 115. RE-010-p15-bookflags-abci-copy identified the
two calls and left this writer unmatched because the float write inlined.

| Call in 0x3699a90 | Value from r13 | Key address | Byte |
| --- | --- | --- | --- |
| 0x3699dac | +0x130 | 0x79c5d4 | p |
| 0x3699dd4 | +0x138 | 0x79c5d5 | n |

The verifier checks both loads, RIP-relative pointers, read-only bytes
and direct calls. The field writer tests serializer byte +11, forwarding
the float directly to 0x4199450 in unnamed mode. Named mode saves xmm0,
passes length one to 0x41c6110 and restores the float. A successful key
write (rax == 2) branches to the same float writer. Otherwise the high
bit and two error words are stored in the output.

The probe adapts RE-009-node115-abci-rmp-f64-serialize-field to a
static library with one-byte names and no allocator dependency.
The temporary source copies use the same two inlining hints as
RE-009-i3923-abci-option-f64-field. All dependencies are local path
patches using versions from the original lock. Cargo uses the enclosed
path-only lock offline. This is a compiler witness for a field writer,
not a reconstruction of the full record or original build options.

Following RE-009-i3923-abci-required-f64-fields, a second build extends
each field name by two bytes. Only +18 changes outside relocations,
and that build matches the registered 0x3d336f0 including all three
destinations. The caller, sibling and both callees are excluded.

Only the 95-byte FDE counts, 86 raw and 83/83 outside the three PC-relative
fields at +6, +40 and +69. The verifier mutates every byte and checks
comparison or edge rejection. From repository root with Python 3.11+,
Capstone, indexed inputs, Rust 1.95.0 and its Linux x86-64 target, run

    python3 research/work-items/RE-009-i3923-one-byte-f64/verify.py
    PYTHONPATH=tests python3 -m unittest test_one_byte_f64_115

The temporary path affects legacy Rust symbol hash suffixes. The
verifier checks both original float references for identity before
removing those suffixes in records. Code bytes and numeric relocation
fields are preserved.
