# RE-011: source names for the node 115 opcode handlers

- Component: `evm`, issue 3918. The handlers are upstream revm code (`dependency`), not first-party credit.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the tables, inference for the names. No window is added and no gate changes.

## Question

Which revm 41.0.0 source function does each slot of the five opcode tables hold, and do the registered labels agree?

## Result

- Each table (`0x6441210`, `0x6441f00`, `0x6485ef8`, `0x6486c60`, `0x649eea0`) has 102 slots that hold one shared
  default handler. They are exactly the 102 opcodes that the 41.0.0 source leaves undefined.
- The other 154 slots hold 154 distinct functions per table, 483 over all five tables (130,188 bytes). Each address is
  the start of a complete unwind extent.
- **One registered label was wrong.** `0x432d5c0` was called `sdiv`. It fills the SMOD slot and calls `i256_mod`
  (`0x4331cd0`), while `sdiv` at `0x432d530` calls `i256_div` (`0x4331b10`). The bytes compared are equal for both.
- The other registered labels with a mangled name from these source modules agree with the table. The log lists the
  count and the handlers that have no byte comparison yet.
- `shared_bodies.py` looks for the same fault in the rest of the EVM lane. It lists four shared bodies whose callees
  differ in name and size. In the other three, the callees are copies of one function under different label styles.

## Earlier work

The tables are not new. `evm-log-opcodes-115`, `evm-create-opcodes-115`, `RE-011-stack-control-flow-115` and other
packets map them and describe many handlers. `evm-arith-opcodes-115` already identified `0x432d5c0` as SMOD by
behaviour. This packet adds the check against the published source and the label check.

## Method

[make_opcodes.py](make_opcodes.py) reads opcode numbers and handler names from the published `revm-bytecode` and
`revm-interpreter` 41.0.0 archives, after checking them against committed checksums. [opcodes.tsv](opcodes.tsv) is the
result. [tables.py](tables.py) reads the relative relocations and unwind extents of the node.

```sh
python3 research/work-items/RE-011-node115-opcode-tables/tables.py --registry
python3 research/work-items/RE-011-node115-opcode-tables/shared_bodies.py
python3 research/work-items/RE-011-node115-opcode-tables/make_opcodes.py DIR
python3 -m unittest tests.test_opcode_tables_115
```

`DIR` holds the two `.crate` files. Output is in [offline.log](offline.log). Controls: a table read one slot off, and a
source list with one opcode removed, both fail the undefined-slot check. The old `sdiv` label is reported when it is put
back.

## Limits

- A name comes from the slot position. It does not show that a handler body is unmodified revm code.
- The label check covers only labels that hold a mangled name. Counts in the log change as windows are added.
- `shared_bodies.py` misses a wrong name when the callees have equal sizes or no registered label.

## Next

Build the handlers without a comparison from revm 41.0.0.
