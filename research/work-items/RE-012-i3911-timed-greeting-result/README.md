# Conditional tail transfer from the timed 160-byte greeting result

RE-012 / transport / rust-core, #3911. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [timed decoder](../RE-012-node115-timed-decode/README.md) at 0x5860cd0 calls 0x4e483d0 at 0x5860d25. LSDA 0x3d4234 has two cleanup ranges [109,164) and [239,279) with landing offset 281 and action zero. At 0x5860de9 the pad saves RAX. It passes RSP+40 to 0x57d7e80 at 0x5860df1 and resumes unwinding at 0x5860df9.

## The conditional branch leaves the function

The Rust model combines the six-form [greeting layout](../RE-012-node115-node-runtime-rejection-task/probe/node/src/connections.rs) with the [decode error model](../RE-012-i3911-decode-cleanups/README.md). The first word is compared with 2^63+5. JNE at +13 transfers directly to 0x57e2a70. Its displacement at +15 is PLT32. The verifier resolves that field separately and compares all four internal conditional transfers without masking their operands.

On equality the byte at +8 selects a decode error. Tag 15 takes the I/O exit to 0x57e1970 via PLT32 at +62. The owned string release uses GOTPCREL at +53, selecting 0x64df4a0 relocated to 0x635de30. All three fields have width four and addend -4.

Only the complete 66-byte result cleanup receives credit. The probe uses an out-of-line greeting release. Its 218-byte helper and 170-byte I/O helper differ in extent from the 166-byte and 206-byte targets. Replay independently checks both prior records and all five greeting references. The original inlining boundaries remain open. A next experiment could isolate the hash destructor in a second compilation unit.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-012-i3911-timed-greeting-result/verify.py
    PYTHONPATH=tests python3 -m unittest test_timed_greeting_result_115

Compare stdout with offline.log. The wrapper matches 59/66 raw and 54/54 outside relocation fields. Replay mutates each byte and tests the three destinations independently. No captured code runs.
