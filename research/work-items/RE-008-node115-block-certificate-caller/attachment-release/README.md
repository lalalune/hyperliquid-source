# RE-008 #3926 attachment list last strong release

Consensus caller, shared ownership glue. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0a6b97a742261a84b9b660fd1e4c299b77935fae.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/attachment-release/check.sh`.
[Offline log](offline.log) includes exact tools, inputs, disassembly, symbols,
raw and placed compiler hex, and locked caller tests (21 per profile).
Independent MIT Rust ABI experiment, rustc 1.95.0 --edition 2021 -O
--crate-type lib --emit obj twice, no dependencies outside std.
No target execution. Prior retained-owners established a call edge only.
A slice iterator initially gave a 156-byte function counting bytes.
Indexing the saved entry base by element count reproduced the complete FDE.

## Controller candidate

ELF VA [0x5a8b3e0,0x5a8b47b), target body SHA-256
2eeed10c69785bbb0d9c2a1ba2fa97c0083e1f183735014e2c200dcdab9f072a.
Consider as shared ownership glue reached from consensus at 0x5b2b592
via slot 0x64e4fa0. No existing start found in the base catalogue.
Both builds give identical 155-byte FUNC sections. Raw equality 146/155,
143/143 outside three four-byte R_X86_64_GOTPCREL fields at decimal
31 (0x64e4cb8 to 0x5a8e7c0), 99 and 139 (0x64df4a0 to 0x635de30).
Applying slot minus four minus field VA gives 155/155 without masks.
155 individually corrupted placements rejected. No registry edit.

The list loop steps 40 bytes and releases the pointer at +32. At last
strong reference it passes the field address to the nested 57-byte FDE
[0x5a8e7c0,0x5a8e7f9), already credited in foundation. That code releases
nonzero byte capacity then decrements +8 unless the address is -1.
The list itself uses capacity times 40 then the same weak policy.
Both pass size 40 for final owner storage. Valid live allocations assumed.
Field names, atomic ordering and source types are inferences. Allocator
internals, exception metadata, concurrency and whole ELF remain open.
No full gate requested. Next replay repeated child references in Rust.
