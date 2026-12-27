# RE-006-node115-orderbook-binary-inventory: which functions of node #115 are orderbook, and what its identity gate still needs

- Component `orderbook`, issue #3915. Part of it; the issue is not finished by this, and no gate is requested or changed.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No registry row, owner or earlier packet is changed here. No function body was matched for this packet.

## Question

1. Which of the 135,313 functions with a frame record are orderbook, decided from the binary and not from the registry?
2. Which points of the identity bar do they not meet, row by row?

## The list

`decide.py` takes every frame record of `.text` and gives each function a decision with the rules of
[RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md). The scan is that of RE-001-node115-l1-shared-binary-inventory.
Order of the signs: a strong or probable answer already published with the rules; the type that a derive text names (R1); all field or
variant names of one orderbook type (R1); a type name that is handed on (R1); a source line in `l1/src/book/` or `l1/src/slab/` that does not
travel into code of other components (R5a); an exact set of one-letter names where every named user is orderbook (R1, probable); an equal
body with the same callees, names, texts and lines (R1, probable). `ob_spec.py` holds the names. A caller, a label or the registry owner is no sign.

[inventory.tsv](inventory.tsv) has every function that is orderbook by a sign, is registered under orderbook, was read by an earlier packet, or has
no window and uses an orderbook function or `books.rs`: 2,366 rows. The list is 1,871 functions, 2,753,317 bytes:

| Decision | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| `orderbook`, strong | 544 | 1,108,241 | a sign in the body |
| `orderbook`, probable | 493 | 733,601 | a weaker sign, named in the row |
| `held`, weak | 760 | 699,329 | registered under orderbook, and nothing in the body shows an owner |
| `lead`, weak | 74 | 212,146 | no window; an earlier packet read it as orderbook from what it calls |

**834 functions (911,475 bytes) stand on no sign.** They are counted because rule R7 keeps an owner where nothing speaks against it, not because they
are shown to be orderbook. `near` says which signed functions stand above them; it is a lead only.

23 more functions without a window (256,082 bytes, decision `undecided`) use orderbook functions or `books.rs` and are not counted. Most are large
bodies such as 0x2bdf8f0 and 0x54a9c70 with lines of several components; a type, a name set or an own line would decide them.
Five of the 23 (0x22efec0, 0x50bdcd0, 0x50be0f0, 0x58e1400, 0x58e1f40) had an orderbook window until merge 2064671eeb of 2026-12-26 dropped the shards
`RE-006-node115-i3915-step2-a/placed-candidates.json` and `RE-006-node115-i3915-step2-b/candidates.json` from the registry index. The files are still in
the repository. With their rows the five would be `held` again: the first three raw-equal (3,045 bytes), the last two with a compiled body of another
length (5,736 bytes). This packet does not restore them.

Functions that a landed list of another component counts are not counted again, whatever their sign: 84 of action-wire, 13 of assets and
2 of abci (column `counted_by`). [proposals.tsv](proposals.tsv) has all owner changes that the signs ask for; the owners decide:

| Owner on main -> proposed | Functions | Bytes |
| --- | ---: | ---: |
| foundation (with rust-core, vendored-crates) -> orderbook | 118 | 99,455 |
| exchange (with vendored-crates) -> orderbook | 30 | 73,641 |
| node-runtime -> orderbook | 19 | 37,888 |
| action-wire/vendored-crates -> orderbook, in no landed list | 16 | 9,171 |
| orderbook/vendored-crates -> orderbook | 11 | 20,142 |
| abci, assets, consensus, dex-registry, risk -> orderbook (the abci list counts the 2 of abci) | 15 | 6,962 |
| action-wire -> orderbook, but the action-wire list counts them | 84 | 44,853 |
| orderbook -> action-wire | 45 | 72,600 |
| orderbook -> foundation (with rust-core, vendored-crates) | 56 | 14,205 |
| orderbook -> assets (`Side`; the assets list counts them) | 13 | 2,905 |
| orderbook -> exchange (`GossipPriorityGasAuction`) | 3 | 75 |

The 104 functions that signs move from orderbook to action-wire, foundation and exchange are in no landed list until those owners take them.

## The bar, point by point

Everything in this table was measured on the files of commit cdcaaadd970af7e4e8f91cb66c4d591958e14c3a, without unlanded work.

| Point | Met | Open | Rows |
| --- | --- | --- | --- |
| 1 window of the full extent | 1,770 functions | 93 without a window (337,611 bytes), 8 with a compiled body of another length (60,724 bytes) | [open.tsv](open.tsv) |
| 2 raw-equal | 1,643 (2,236,321 bytes) | 123 equal outside relocation fields only (114,150 bytes), 4 of equal length but unequal (4,511 bytes) | open.tsv |
| 3 relocation fields | 37,701 recorded fields sit on an operand of their type and reach a destination of the right kind | 1,861 fields in 126 windows are not filled; 125 windows have no relocation record in their chain | [fields.tsv](fields.tsv), [placed.tsv](placed.tsv) |
| 4 calls and jumps | 4,196 of 4,287 called functions have a matching window | 81 without a window, 8 of another length, 2 unmatched; 1,495 of those with a window are equal outside relocation fields only | [calls.tsv](calls.tsv) |
| 5 data | 2,828 of 2,917 addresses lie in a registered data window | 66 in `.rodata`, 23 in `.data.rel.ro` | [data.tsv](data.tsv) |
| 6 unwind records | 1,721 equal, 5 equal but for end-of-object padding | 145 without a verdict: the 105 functions that have no equal body, and 40 more | [unwind.tsv](unwind.tsv) |
| operand content | 3,038 fields equal | 10,699 fields in 1,260 windows have no recorded compiled content; 50 are not equal, 162 differ in a path or line | findings.tsv.xz, [notable.tsv](notable.tsv) |
| reused bodies | 148 of 183 have a text, a constant or a specific callee that agrees | 35 have none: 15 carry the body of another type or text, 17 call other functions, 3 have no witness | [reuse.tsv](reuse.tsv) |

- The destination of every one of the 1,861 open fields can be read from #115 and is in `fields.tsv`. All but 6 lie in a window, a data window or an
  import. The six are four `.rodata` addresses without a data window (0x5ef5e0, 0x7bfd3c, 0x7c07f8, 0x919c98) and the two calls of 0x5187640 and
  0x5187ac0 to 0x590da50 and 0x5905cf0, which have no window. A destination read from #115 does not say what the compiled source pointed to.
- Point 3 uses the relocations that the newest record in the chain of a row lists. For the 125 windows without one, nothing says which bytes the
  linker filled, so their operand types are not checked.
- 2,428 calls go through a pointer; they have no static destination and are not in `calls.tsv`.
- Operand content was judged by the scripts of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md) with this list
  (`operands.py`). No harness was compiled again, so "not recorded" is open, not wrong. Of 1,770 windows 269 refer to no data and 194 have every
  data operand equal.
- The 50 unequal fields are 20 placeholder texts (a run of `x` instead of the type name in `Visitor::expecting` functions of
  RE-001-node115-first-party-debug-wave1-census) and 30 fields whose record keeps more bytes than the operand reads: in all 30 the record begins with
  the 20 or 22 bytes that #115 has there, and the neighbour behind them is another one. Those 30 are a limit of the record, not a wrong text.

## Limits

- A name set shows a reader or writer of a type, not that the type is defined in the order book. Owners of types come from the shared tables.
- One-letter names are common. They count only with an exact set and only orderbook users above, and never as strong.
- Raw-equal does not prove the content of operands, the owner, or that the source is the original one.
- The state columns are a snapshot. `--check` proves the decisions, addresses, destinations and `equal` verdicts again from the binary; it compares the
  compare states with nothing, because main moves.

## Checks

```
python3 -B research/work-items/RE-006-node115-orderbook-binary-inventory/decide.py --check
python3 -B research/work-items/RE-006-node115-orderbook-binary-inventory/measure.py --check
python3 -B research/work-items/RE-006-node115-orderbook-binary-inventory/operands.py --check
python3 -B tools/run_tests.py --only tests/test_orderbook_binary_inventory_115.py
```

Each has corruption controls. The output is in [offline.log](offline.log). Its `view:` lines name the commit of main whose files the scripts read; a local
wrapper took them from Git because the shared checkout was behind. `measure.py --write` and `operands.py --collect` make the tables again.
