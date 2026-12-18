# Two node pollers share an unwind layout and a protected callee

RE-012 / node-runtime / rust-core, #3927. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [connection capture inventory](../RE-001-node115-connection-captures/README.md) links these two callers. Each has a cleanup for a 25-byte protected range with action zero. Decoding the call-site tables from the FDE index gives the following rows.

| Poller | LSDA row | Start, length, pad | Protected call | Cleanup call | Target |
| --- | --- | --- | --- | --- | --- |
| 0x2aeaef0 | 0x25f42a | 14057, 25, 19462 | 0x2aee5ec | 0x2aefb01 | 0x2a98680 |
| 0x2cb6500 | 0x275944 | 13886, 25, 19359 | 0x2cb9b51 | 0x2cbb0aa | 0x2c86b80 |

Both protected calls use slot 0x64df730 relocated to 0x1680e60. Each landing pad saves RAX in R14 and passes RSP+0x3210. The cleanup releases a byte buffer and a four-byte element buffer, then checks the word at +104. The two four-byte GOTPCREL fields at +20 and +45 have addend -4. Both resolve to slot 0x64df4a0 and then 0x635de30.

## Independent offset check

The ordinary paths at 0x2aebaec and 0x2cb710c read RSP+0x3278, exactly 104 bytes beyond the cleanup argument. Both test the handle, load its first word and call through table offset zero. The wrappers tail-jump through that same slot. The Rust model uses a nullable handle. Reducing padding by one word moves the load from 104 to 96 and changes only code byte +52. The callback is data-dependent. Its identity and the original buffer types remain unknown. A next step is to trace handle initialization before the protected calls.

## Reproduction

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-012-i3927-poller-handles/verify.py
    PYTHONPATH=tests python3 -m unittest test_poller_handles_115

Compare stdout with offline.log. One compiled function matches two distinct 66-byte FDEs, 116/132 raw and 116/116 outside relocation fields. Replay checks all four allocator references and single-bit mutations at every position. No caller or callback credit. No captured code runs.
