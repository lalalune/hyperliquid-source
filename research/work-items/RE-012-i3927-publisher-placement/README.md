# Execution publisher construction and unwind (RE-012, #3927)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This revisits the [first peer model](../RE-012-i3927-node-runtime-1226-peers/)
at `0x4dfe550..0x4dfe6c6`. The original candidate remains in the first
row of `research/byte-windows/seven-node-runtime-01-1226.json` under
`prior_candidate`. The current row counts the same 374 bytes once.

## Observations

Two callers pass the address of the field at +0x208 and set the byte at
+0x55e after the constructor returns. Their cleanup paths check that byte,
pass the same address to the destructor and clear the byte. The destructors
agree on all three shared handle offsets and release targets.

| Poll FDE | Call offset | Flag check | Destructor | Sender at +0x2a0 |
| --- | --- | --- | --- | --- |
| 0x2af0660 | +0xb2b | +0x3e20 | 0x2abca20 | 0x2a93e20 |
| 0x2cbbbe0 | +0xc80 | +0x3f23 | 0x2ca0990 | 0x2c829a0 |

There are eight copies of the little-endian double 0.01 in .rodata.
Two other functions load the 16-byte execution_sender string, the double
at 0x458e48 and the same indirect call slot. Their exception tables
identify which cleanup consumes the temporary sender on failure.

| FDE | Observer call | Landing pad | Temporary sender | Cleanup call |
| --- | --- | --- | --- | --- |
| 0x2af45f0 | +0x1132 | +0x1b18 | rsp+0x240 | +0x1b24 |
| 0x2cc1120 | +0x131e | +0x348b | rsp+0xec0 | +0x3496 |

Both pads call 0x4de6f50. The next conditional release uses the same
slot as the +0x2c8 field in both destructors. The initialized sender
calls in the first table would give the wrong displacement on unwind.

## Interpretation and limits

The independent Rust layout associates the two stack arguments with
+0x298 and +0x290, and r8 with +0x2c8. Matching the successful stores
to the unwind loads gives the following bindings in cleanup order.

| Compiler field | Input | Member | Slot | Destination |
| ---: | --- | --- | --- | --- |
| 298 | rsp+0x2b8 | +0x298 | 0x64e72b8 | 0x5a8da20 |
| 326 | rsp+0x2b0 | +0x290 | 0x64e6f20 | 0x5a8ca60 |
| 348 | r8 | +0x2c8 | 0x64e7240 | 0x5a8b840 |

The destructor also supplies the repeated panic slot and the resume
stub. The verifier checks the latter against the PLT relocation and
selects memcpy by its unique GLOB_DAT import. All ten fields use
S + A - P with addend -4 and a zero placeholder. For GOT references S
is the slot. The resolver excludes the compared FDE and discards prior
target and slot values. Only the comparison step reads its machine code.

Observer, sender and shared handle type names are model interpretations.
The peer harness still uses stand-ins for callees. This resolves local
operand placement only. Helper semantics, independent whole-program
linking, runtime behavior and whole-ELF identity remain open. No extra
function, coverage range or completion gate is claimed.

## Evidence

Change types: non-ui

Test results: Base `3a82ee0ef0e` plus this change on Linux x86-64.
[Offline output](offline.log) records exact commands, tool versions and
17 passing tests, including corrupted stack and landing-pad controls.
The existing harness emits dead-code warnings for the model fields.

Proof of change: [comparison.json](comparison.json) preserves all raw
difference offsets, witness hashes, calculated and observed operands
and unwind bytes. Two clean offline Rust 1.95.0 ThinLTO builds with 16
codegen units yielded the same object. Placement raises raw equality
from 334/374 to 374/374 without a mask. The CFI program agrees after
excluding trailing padding and the LSDA pointer. The 32 exception
table bytes, including alignment, compare directly.

Runtime logs: [Static replay and tests](offline.log). No captured
program ran. From the repository root, replay with
`python3 -B research/work-items/RE-012-i3927-publisher-placement/verify.py`.
Add `--rebuild` to repeat both builds. The additional controls are in
`tests/test_node_runtime_publisher_placement_115.py`.
