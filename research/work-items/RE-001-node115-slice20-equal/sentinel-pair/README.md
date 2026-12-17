# RE-010 #3914 — Tag 116 optional range pair

Linux x86-64 #115 l1-shared SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 45f7ae21fb6ff961788b1c13e01143f1d6a032cb the paired range model
covered only tags 54/62. Added sentinel_pair.rs and its export in
src/node115-slice20-equal for equal tag 116 records.

## Evidence

Change types: non-ui

Proof of change: From repository root run
`bash research/work-items/RE-001-node115-slice20-equal/sentinel-pair/check.sh`.
[offline.log](offline.log) records versions, hashes, raw ELF instructions
and Rust object output. Offline only. Uses sibling byte-slices FDE and
bcmp relocation checks, optional-tail fixture compiler and inline-fields
dispatch replay. ELF VAs in 0x5378220..0x537aa59 map to VA minus 4096.
Table 0x922128 slot 96 points to 0x5379937. R13 and RSP+8 are record
bases. Exactly 2^63 at +8 or +32 suppresses that range on that side.
Both absent skips it, one absent fails. Other markers need not agree.
Present pairs compare lengths at +24/+48 then bytes via +16/+40.
0x5379acc leads to the first bcmp at 0x5379aed, zero rejoins 0x5379959.
Second presence combines SETE results via AND to 0x5379d53 or compares
bytes at 0x537913f. Success reaches 0x53786c0, mismatch 0x5379d60.

Test results: 43776/43776 synthetic decisions agreed with the decoded
operand evaluator, visiting 42/42 instructions up to the two exits.
Four markers per slot including adjacent invalid probes, complementary
lengths 0..8, isolated changes to each buffer byte and length. Pointer
slots store synthetic bytes. Seven single-bit controls changed decoded
operands or edges. Locked debug/release 15 each, Clippy and fmt passed.

Runtime logs: offline.log includes identical duplicate optimized builds.
Both target calls use GOT 0x64df9f8 for bcmp, source tag116 +0x52/+0x83
have bcmp GOTPCREL relocations at +0x54/+0x85. Both call opcodes match
ff15, both raw displacements differ from object zeros. No masks, linked
comparison, ABI, libc implementation, actual node execution, complete
tracker identity, registration or gate claimed. Next check single-range
entries at 0x53790f2 and 0x5379809.
