# Optional order ID in the fallible MessagePack writer

RE-010 / #3919, exchange, vendored-crates, Linux x86-64 node 115.

RE-001-node115-order-status-nested-fields describes the ID field.
RE-001-node115-exchange-item-writers registers the enclosing order
writer and its owned counterpart. This covers 0x526ebb0..0x526ed08.

The filled and resting paths call the helper at 0x5189223 and 0x51892c8.
Both pass r14 in r8 and five bytes from 0x91e452 as the field name.
The helper can write the key and a hexadecimal string through 0x57cf860.
The middle operand reaches converter 0x2eabb50 through slot 0x64e4d08.
The option tag precedes the 16 input bytes. The output buffer is 34
bytes and the skip-leading-zero flag is clear. A control retains that
buffer and shortens the input to 15. Only the immediate at +94 changes.

The helper also has a nil arm that can grow the fallible writer using
0x5963650 and 0x5963a10. Its presence does not prove that the caller
passes an absent ID. All four helper destinations and the parent
already have records and receive no additional coverage.

The probe follows the exchange item layouts and the path-only Cargo
setup of RE-009-i3923-one-byte-f64. It retains to_vec and to_vec_named.
The hex and amount routines are external Rust boundaries. The probe
is never executed. Records omit temporary symbol hash and LLVM suffixes
after checking the original symbol roles and repeated string reference.

One complete 344-byte FDE, 328 raw and 324/324 outside five fields.
All 344 mutations checked. From repository root with Rust 1.95.0, the
x86-64 Linux target, Python 3.11+, Capstone and indexed inputs, run

    python3 research/work-items/RE-010-i3919-cloid16/verify.py
    PYTHONPATH=tests python3 -m unittest test_cloid16_115
