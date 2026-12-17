# RE-005-i3912-eip712-field-tokens

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Two out-of-line EIP-712 field-token helpers match their exact node 115 FDE extents, relocation-qualified,
in an independent rustc 1.95.0 ThinLTO rebuild: 2 FDEs, 467 B, 383/383 non-relocation bytes, 21 relocations
bound at the node 115 site. Both windows are newly registered; neither extent was in the registry or the shards before.

| Node 115 FDE | Bytes | Helper | GOT callers (struct hashes) |
| --- | --- | --- | --- |
| 0x4527580..0x452766b | 235 | agent_name_token(&Option<String>) -> Token::String | 0x43d3610, 0x442b240 (ApproveAgent) |
| 0x3b83c80..0x3b83d68 | 232 | abstraction_token(&Abstraction) -> Token::String | 0x44278e0, 0x443b000 (UserSetAbstraction) |

The callers are the struct hashes already matched by RE-005-i3912-eip712-struct-hash-fields, which reach these
helpers through GOT slots.

## Observations

- 0x4527580 clones the string twice: two malloc + memcpy, then sdallocx of the first copy. It has no
  capacity-overflow check before the second allocation. name.clone().unwrap_or_default().clone() reproduces it;
  .to_string() in that position adds the check and grows the function to 243 B, see control agent-name-to-string.
- 0x3b83c80 is to_string() with an inlined single-argument write! Display. It loads the variant name through an
  absolute pointer table in .data.rel.ro at 0x6479868, whose five R_X86_64_RELATIVE slots resolve to default,
  disabled, dexAbstraction, unifiedAccount and portfolioMargin, plus a length table in .rodata at 0x7bc6b8.
- Node 115 has exactly one code reference to each table, at 0x3b83ca9 and 0x3b83cb4.

## Inference and build device

Rebuilt alone, the helper uses LLVM relative lookup tables (movsxd) instead of the absolute pointer table:
control no-second-display-user has the same 232 B size but is not relocation-qualified. fields.rs therefore adds
a second to_string() user, abstraction_string, in the same crate. In the rebuild both functions then reference one
shared switch table, and LLVM relative-lookup-table conversion requires a single use, so the absolute table stays.
**abstraction_string is a build device, not recovered source.** Node 115 shows only one code user of each table,
so what blocked the conversion in the original build is still unknown.

The jemalloc global allocator in driver.rs is required: with the system allocator the cleanup path calls free and
the function is 228 B.

## Reproduce

    bash research/work-items/RE-005-i3912-eip712-field-tokens/build.sh work/i3912/eip712-field-tokens-build
    python3 research/work-items/RE-005-i3912-eip712-field-tokens/verify.py --generate work/i3912/eip712-field-tokens-build --self-test
    python3 research/work-items/RE-005-i3912-eip712-field-tokens/controls.py

offline.log holds these commands with their output. verify.py --self-test needs only the committed files and
the node binary.
