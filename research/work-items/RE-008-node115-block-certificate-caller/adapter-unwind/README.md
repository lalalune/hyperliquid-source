# RE-008 #3926 certificate validation and unwind

Consensus Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6f55a262713a9dc660ee432ffa18ac7beb432f5d. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/adapter-unwind/check.sh`.
Offline only. [Log](offline.log) contains rustc 1.95.0 flags context,
symbol and relocation tables, raw target disassembly and tool versions.
Two identical -O edition 2021 library objects, std only. The script checks
both plain compiler hex files and [records](records.json). No target execution.

## Evidence

The earlier retained-owners trace ended at normal return. Calls from
0x4facdd8 and 0x4fad00c enter ELF VA [0x5b2b500,0x5b2b5df).
A tag-first union experiment produced the same extent but stored 46 at
+0x35 before the pointers. The target stores it at +0x3d after them.
Using Result with a 72-byte error and 46 possible discriminants reproduced
both orders of work, transfer on success and ordered destruction on failure.
The error type is a layout hypothesis. The local validation boundary models
the direct call to 0x4fadcc0. Its forwarding stub is excluded from comparison.

The 44-byte LSDA at 0x3f42a4 matches the compiler table including padding.
Call-site offsets [0x1c,0x2e) land at +0xc4 and [0x79,0x84) at +0xa5.
Validation unwind therefore drops both owners via 0x5b0b620, while block
release unwind drops just the list. Cleanup failures route to the panic
slot. The 28-byte pair LSDA at 0x3f1970 also matches. The pair releases
the list even on block unwind. Strong decrement order and slow-call slots
agree with the normal path. Runtime symbol roles except the imported
_Unwind_Resume are inferred from compiled calls and ELF relative rows.

## Controller candidate and limits

First-party adapter only, 198/223 raw, 191/191 outside eight relocation
fields, 223/223 placed. Pair [0x5b0b620,0x5b0b687) is compiler glue
already registered as node115-w20-unattributed-b-5b0b620, 89/103 raw,
83/83 outside five fields, 103/103 placed. Each field uses destination
or GOT slot minus field VA minus four. All 326 single-byte bit flips
rejected. No masks. Placement uses observed bindings. Callee identity,
entire unwind runtime and complete node equivalence remain open.
No full gate requested. Next connect retained validation to ordered
cleanup on rejection and unwind using the matched adapter as an oracle.
