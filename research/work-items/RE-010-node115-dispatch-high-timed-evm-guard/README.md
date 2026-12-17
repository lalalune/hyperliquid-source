# RE-010 · Timed SendToEvmWithData guard at 0x58c17e0

Issue #3924, action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. All addresses are ELF VAs,
ends exclusive. This packet compares one previously unregistered FDE between
the [timed entry wrapper](../RE-010-node115-timed-recording-wrappers-wave2/)
and the actual send handler. It adds no credit for the recording instance.

## Evidence

Change types: non-ui

Proof of change: The timed wrapper at 0x54fb060 copies a 20-byte user to its
stack and calls 0x58c17e0 at 0x54fb6a3. The guard reads a byte at state
+0x42ad. Zero returns tag 15 with the word 0x92 at output +16, skipping
the call. Otherwise it calls 0x5577ed0 with the return area on the stack,
state, user and action. Word 0x1a2 returns tag 14. Other results copy all
112 bytes to output +16 and return tag 15. The other bytes in the disabled
and successful outputs are unspecified.

Independent corroboration comes from the timed router at 0x55f99b0. Its
RIP-relative table at 0x927b08 selects 0x55f9ca6 for entry 75. That arm
checks the same byte, branches to 0x55fa9fc for 0x92, and calls 0x5577ed0
at 0x55f9cc4 before comparing the same word. The action name follows the
[arm map](../RE-010-node115-dispatch-switches-aligned/arms.tsv).
The enum layouts are witnesses based on the [fallible wrapper
model](../RE-010-node115-fallible-handlers/), not unique type recovery.

Test results: Two fresh links of [main.rs](main.rs) produced identical ELF
hashes. The full 129-byte guard symbol matches 126 raw bytes and 125/125
outside one four-byte field. Byte offsets 30, 31 and 32 differ. The
[linked bytes](rebuilt.hex) are unchanged compiler output. The linker's
.rela.text entry at +30 is R_X86_64_PLT32 against a section symbol.
The verifier checks S+A+4 against both the decoded call and the exact
Fixture send symbol. Node #115 lacks .rela.text, so the target kind is
validated as E8 signed rel32 and the destination as the independently
observed send FDE. The original linker relocation name is unrecoverable.
A recording destination of 0x55774c0 fails even though only the masked
field changes. Each single low-bit flip across the target body fails,
as do mutations of the link type, offset, addend and call operand.

Runtime logs: [Offline replay](offline.log) and [raw comparison](records.json)
include both body hashes, full compiler command, relocation and controls.
The standalone Rust fixture uses the sysroot only. It delegates through
a callback outside the comparison. Neither probe nor capture is executed.

## Reproduce from repository root

Use Python 3.12 with pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0
(59807616e), Linux x86-64.

```sh
python3 research/work-items/RE-010-node115-dispatch-high-timed-evm-guard/verify.py
python3 -m unittest tests/test_action_dispatch_high_timed_evm_guard_115.py
```

The callback models an ABI boundary. The 2,568-byte send handler, payload
layout, EVM effects and unwind equivalence remain open. No gate change.
Next trace the send handler's first payload conversion at 0x5577efa.
