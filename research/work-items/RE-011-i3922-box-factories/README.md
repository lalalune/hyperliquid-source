# Who frees the router factory after the indirect call?

RE-011 / evm-rpc / rust-alloc, #3922. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [permit routing trace](../RE-011-evm-permit-routing-115/README.md)
identifies the 40-byte state factory at table 0x6450488 +32. The adjacent
table has the same method layout but moves the callback to the front.
This changes the stack copy and the protected interval.

| Entry | Table | Clone | Callback offset | Copied bytes | LSDA | Protected offsets | Pad |
|---|---|---|---:|---:|---|---|---:|
| 0x2cfe450 | 0x64504b8 | 0x2cfe8a0 | 0 | 8..48 | 0x278f08 | [41,46) | 84 |
| 0x2cfe4c0 | 0x6450488 | 0x2cfe810 | 32 | 0..32 | 0x278f14 | [32,37) | 75 |

Each clone materializes its own table in RDX and passes the matching size
to the allocator. Both consumers pass RSP to the callback in RAX. On
success R14 and R15 preserve the returned pair across sized deallocation.
On unwind R14 holds the exception instead. Both exits release RBX through
slot 0x64df4a0 with the table size, then return or resume respectively.

The word arrays model moves only. The callback destination depends on the
box contents. Which producer installs the larger box remains open. No
coverage is claimed for constructors, tables, clones or callback bodies.

Run at repository root with Rust 1.95.0 (x86_64-unknown-linux-gnu),
Capstone 5.0.7 and the node FDE index available.

    python3 research/work-items/RE-011-i3922-box-factories/verify.py
    python3 -m unittest discover -s tests -p test_box_factories_115.py

The two complete ThinLTO sections give 189/213 raw bytes and 189/189
outside six compiler fields. Flipping any byte breaks the comparison
or changes a checked edge. The captured node is never executed.
