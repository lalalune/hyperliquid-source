# RE-009-node115-abci-dispatch-operand-audit: do the compiled objects of abci and action-dispatch hold what the node holds?

- Components: `abci` (#3923) and `action-dispatch` (#3924). Part of each; no issue is finished by this, no gate and no registry row changes.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- Question: a window can be raw-equal although an operand of the compiled code pointed to something else, because relocation fields are filled with the destination read from #115 (owner decision, 2026-12-17).
  For every operand that reaches `.rodata`, `.data.rel.ro`, `.data` or `.bss`: does a packet show that the compiled object holds the same content?

The scripts are those of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md); [run.py](run.py) gives them two other components and their
binary lists ([abci](../RE-009-node115-abci-binary-inventory/README.md), [action-dispatch](../RE-010-node115-action-dispatch-binary-inventory/README.md)). The classes are explained there. **Nothing was compiled for this audit.**

## Result

| | abci | action-dispatch |
| --- | ---: | ---: |
| matched windows of the list | 2,078 | 724 |
| windows without an operand that reaches data | 773 | 323 |
| windows with every data operand equal | 28 | 7 |
| fields: equal | 535 | 95 |
| fields: only a path or line differs | 29 | 4 |
| fields: only a placeholder was compiled | 3 | 0 |
| **fields: not recorded in the evidence** | **5,895** | **624** |

*Not recorded* means open, not wrong: no packet kept the compiled content. In abci about half of these fields are the vtables that the visitors of the state root pass on
(RE-002-node115-elf-root-visitors, -enums, -maps, -shapes and -lists: 2,413). [counts.json](counts.json) has the open fields per packet, `findings.tsv.xz` every field.

**Shown to be wrong or a placeholder** ([notable.tsv](notable.tsv)): the three `Visitor::expecting` functions `0x2773070`, `0x4229160` and `0x4d9c630` hold the text `tuple struct L1TxHash`; the harness has a run of `x` of that length.

**Bodies used for another window** ([reuse.tsv](reuse.tsv), 146 rows): 11 abci rows have other texts or data than their source and nothing that agrees, and eleven copies of `0x4d3f7f0` (12 bytes) have no witness besides the shape.
Two of these say more:

- `0x5678ae0` writes the key `uaR`; the body that it carries was compiled for `pmr`, with another element writer.
- `0x475b9e0` prints `ErrorStack`, a type of the `openssl` crate; the body that it carries prints `AbciDigest`. It is library code, not abci.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-abci-dispatch-operand-audit/run.py --check     # classes again from content and #115, controls
python3 -B tools/run_tests.py --only tests/test_abci_dispatch_operand_audit_115.py
```

[offline.log](offline.log) is the output of the first. Controls: a changed byte, a run of one letter, an address moved by one, a changed jump table entry, Location line, word or pointed-to text is refused.

Limits: the audit sees only what packets wrote down. Callee fields are not judged here; the lists count their windows. Code: MIT.
