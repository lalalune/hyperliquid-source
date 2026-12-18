# Four protected calls share the RPC limiter tracker cleanup

RE-011 / evm-rpc / rust-core, #3922. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [limiter constructor](../RE-011-node115-evm-rpc-identity-batch-2/README.md) at 0x175ceb0 uses a 104-byte tracker. Its [unwind reconstruction](../RE-001-i11364-w43-evm-rpc-limiter-unwind/README.md) establishes the exception table. Which tracker fields survive to cleanup when the second allocation fails?

| Protected offsets | Call | Landing pad |
| --- | --- | --- |
| [274,304) | 0x175cfda | 0x175d230 |
| [504,534) | 0x175d0c0 | 0x175d21a |
| [838,854) | 0x175d200 | 0x175d230 |
| [856,872) | 0x175d212 | 0x175d21a |

The verifier decodes LSDA 0x19d804. All four rows have action zero. The earlier pad decrements a shared count. Both outcomes reach 0x175d233, also reached directly from the later pad. The call at 0x175d23b passes RSP+216 to 0x1757b10. The next call resumes unwind at 0x63f0a50.

The wrapper checks capacity at +0 and loads the pointer at +8 for a byte-sized release. Its four-byte GOTPCREL at +20 with addend -4 selects 0x64df4a0 relocated to 0x635de30. It then tests the handle at +80 and dispatches through the first table word when present. The constructor tests RSP+296 at 0x175cf58 and 0x175d03e, independently giving 296 minus 216 equals 80. Moving one padding word past the handle preserves size 104 and changes only instruction byte +27 from 80 to 72.

## Replay and limits

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-011-i3922-limiter-tracker/verify.py
    PYTHONPATH=tests python3 -m unittest test_limiter_tracker_115

Compare stdout with offline.log. Only the complete 41-byte wrapper receives credit, 37 bytes raw and all 37 outside the allocator field. Replay checks single-bit mutations at each byte. No captured code runs. The concrete error type and indirect destination remain open. Tracing the error assignment in the tracker producer could identify the callback table.
