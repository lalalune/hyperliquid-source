# RE-008 #3928: destinations of the last masked staking windows

- Component: `staking` (part of #3928). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: 12 windows registered under staking equal #115 only outside their relocation fields. Where does each field lead, and is the operand one that
  its relocation type allows?

## Result

All 1,133 fields of the 12 windows (68,475 bytes) have a recorded destination, pass the rules of the
[engine](../RE-001-node115-relocation-engine/README.md) and are filled. No field is left open and none is refuted.

| Basis of the destination | Fields |
| --- | ---: |
| predicted from symbols, imports or a jump table, without reading the field | 77 |
| read from #115, and another registered window supports it (same body or the same table) | 61 |
| read from #115, and nothing else supports it | 995 |

| Destination | Fields |
| --- | ---: |
| start of a function | 648 |
| GOT slot of a function | 138 |
| `.rodata` | 176 |
| `.data.rel.ro` | 147 |
| jump table | 16 |
| `.plt` | 8 |

The windows are serde readers of staking records: `0x1ea05e0` `0x1f0c9c0` `0x1f4a3a0` `0x1f9ad20` `0x404eaa0` `0x40d3500` `0x40daed0` (JSON text) and `0x2012290`
`0x20ac350` `0x39cf110` `0x3a5c4e0` `0x56d4d90` (CValidatorProfile from buffered content). They got the owner staking in
[RE-001-node115-staking-binary-inventory](../RE-001-node115-staking-binary-inventory/README.md). After this packet no window registered under staking without a
dependency tag has an open relocation field.

## Limits

- **1,056 of the 1,133 values were read from #115.** The rows count as raw-equal by a decision of the project owner (2026-12-17). For those fields the packet shows a
  possible destination, not that our source names the same function or the same text. The harnesses have stand-in types, so some of the callees and texts will differ.
- 78 windows of the staking list stand under `foundation/vendored-crates` with open fields. They belong to other work and are not touched.
- No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-008-i3928-staking-relocations-final
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --self-test
python3 -m unittest tests/test_staking_relocations_final_115.py
```

[offline.log](offline.log) is the output of the two commands. [previous.json](previous.json) and [witnesses.json](witnesses.json) pin the rows and the evidence that were used;
[comparison.json](comparison.json) has one record per window and `[offset, type, addend, operand address, final destination, class, basis, check]` per field.
