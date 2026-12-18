# RE-008 · Optional block cleanup at two landing pads

Consensus #3926, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 9a7dff5d024fae8f37b235860bb5bc535c15a8f5.
All addresses are ELF virtual addresses.

The [lock snapshot packet](../RE-001-node115-foundation-lock-snapshot/README.md)
identifies 0x4fbbf50. Which stack objects does this caller release on
unwind, and do they share a parent destructor?

## Evidence

The call-site table at LSDA 0x386ae8 gives two protected ranges.
Offsets below are relative to 0x4fbbf50. Both landing pads save RAX
in RBX and join at +1094 before the resume call to 0x63f0a50.

| Range | Pad | Argument | Call | Destination |
|---|---|---|---|---|
| [689,741) | 0x4fbc376 | RSP+0x1f0 | 0x4fbc381 | 0x4f2d880 |
| [893,904) | 0x4fbc33a | RSP+0x68 | 0x4fbc342 | 0x4f30cd0 |

Both 50-byte bodies negate a copy of the first word. Overflow selects
RET at +11 for the absent case. Zero capacity skips the buffer free.
Otherwise SHL scales capacity by 32. Both present paths advance 24
bytes to the parent and jump to 0x4f34080.

The [probe](probe.rs) adapts the [existing block model](../RE-008-node115-consensus-writer-depth/cleanup.rs).
Without the cold-path hint the compiler places RET last (70 26 at +9).
Marking the present arm cold produces 71 01 c3 at +9. This choice was
informed by the observed order. It cannot establish branch frequencies.
The local parent body is 142 bytes. The verifier separately compares
the prior 443-byte parent object and checks all seven targets. Neither
parent nor caller receives new credit.

[Records](records.json) preserve 88/100 raw and 84/84 non-field matches.
Each wrapper has GOTPCREL at +33 to 0x64df4a0 (RELATIVE to 0x635de30)
and PLT32 at +46 to the parent, width four and addend -4. Both qualify
after relocation. Neither is raw equal. One-bit changes at each byte
separately fail comparison or destination checks. Next trace stack
writes to distinguish exact types from layout equivalents.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7
and Rust 1.95.0 for x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-008-i3926-block-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_block_unwind_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The [replay](offline.log) builds both variants with ThinLTO, O3,
overflow checks and one codegen unit. The probe assumes one-time
consumption. Static comparison only. No captured code is executed.
