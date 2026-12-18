# RE-012 · Greeting cleanup after a protected call

Transport #3911, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 6e99ebf1765b100ebf5c2e57ec9aa6014853a8b0.
All addresses are ELF virtual addresses.

Does the unwind path in 0x4fbac40 release the byte buffer and inline
hash in the order suggested by the [ABCI decode model](../RE-012-node115-transport-abci-decode/src/abci.rs)?

## Evidence

At LSDA 0x3868e4 the call-site row eb 01 10 aa 02 00 covers offsets
[235,251), including the call at +245. Its landing pad at offset 298
saves RAX and passes RSP+8 to 0x4f35660 at 0x4fbad72. The next call
at 0x4fbad7a goes to 0x63f0a50.

In the 44-byte cleanup, the load at +0 reads the word at object+16.
The two branches 78 22 74 17 distinguish three cases. A negative word
returns at +43. Zero skips directly to +34. Positive capacity releases
the pointer at object+24 with the original size before reaching +34.
The final ADD advances by 40 to the inline hash.

The [records](records.json) retain 36/44 raw matches and all 36 non-field
bytes. The GOTPCREL at +26 resolves to 0x64df4a0 then 0x635de30 via
RELATIVE. The PLT32 at +39 reaches 0x4f33bb0. Both widths are four with
addend -4. A one-bit change at each position separately breaks comparison
or destination validation.

The local probe uses layout substitutes for signatures and fixed rows.
Its hash destructor is 190 bytes. The [prior evidence](../RE-012-node115-transport-abci-decode/README.md)
independently reproduces the complete 492-byte target outside eight
fields. The [replay](offline.log) checks all eight targets, including
two references to 0x51dda90. Only the outer cleanup is registered.
The exact enclosing type and the meaning of the first 16 bytes remain
unknown. Next trace writes to the stack object before the protected call.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7
and Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-012-i3911-greeting-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_greeting_unwind_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier compiles the manifest-pinned model with ThinLTO, O3,
overflow checks and one codegen unit. The probe assumes valid vector
storage on the active path and one-time consumption. Static comparison
only. No captured code is executed.
