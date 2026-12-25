# RE-006 node 115: order-modify lookup twins 0x23e7280 / 0x23e7940, index lookup inlined (partial, unequal extent)

Component: orderbook. A second pair of instances of the function in RE-006-node115-orderbook-p03-modify-58f9270.
**This is not a match.** The packet adds no registry window and claims no coverage.

## Observations (node 115 disassembly)

- 0x23e7280..0x23e793e and 0x23e7940..0x23e7ffe, 1,726 B and 408 instructions each, frame sub rsp, 0x88. With branch
  and call targets and rip displacements masked the two bodies are equal; their direct call targets are also equal.
- Direct callers: 0x2c26ecd calls 0x23e7280 and 0x2c27167 calls 0x23e7940. The known pair 0x58f9900 / 0x58f9270 is
  called at 0x555d66f / 0x555d919 (and at 0x555f2ff / 0x555f5a9). None of these callers has a registry window; each
  follows an `exchange` outcome-apply window (0x2c26b80, 0x555d320).
- Checks, error codes 0x3b / 0x3c and field offsets are those listed in the 58f9270 packet. The difference is the by-oid
  index lookup, which is inlined here: no entries, one entry compared directly, or hash
  `oid * 0xf1357aea2e62a9c5 rol 20` followed by the probe 0x26f5c10.

## Result (partial)

record.py builds book.rs with the build() of RE-006-node115-orderbook-p03-lifecycle/census.py (rustc 1.95.0, rlib at 4
codegen units, thin-LTO bin, post-LTO object read; nothing built is run). Two builds with an empty CARGO_HOME are equal.

| Target | Target size | Built size | Equal instructions, registers masked |
|---|---|---|---|
| 0x23e7280 | 1,726 B | 1,710 B | 399 of 408 |
| 0x23e7940 | 1,726 B | 1,707 B | 396 of 408 |

The counts with exact operands are the same.

## Known gaps

- Both: the target stores the order id to [rsp+0x30] before the first user lookup; the build stores it after. The build
  also has an extra jump with reloads on the path that leaves that lookup, and different alignment padding. The 58f9270
  pair has the same late store.
- 0x23e7940 only: the build has `test [mem],reg` where the target has an and/cmp pair. That instance carries
  target_feature(sse2), a build device that keeps the two instances separate, not a claim about the node.
- 261 further variants of the trigger-order helper (bool or Option by value) were built; none was closer.

## Inferences

- That this is the same source function as 0x58f9270, compiled with a different inlining decision, is inferred from the
  equal checks and offsets. Which twin is spot and which is perp is not established.
- Type and field names are guesses; callees are placeholders.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-modify-inline-23e7280/record.py --out SCRATCH

tests/test_orderbook_modify_inline_23e7280_115.py checks the bodies and records against the node.
