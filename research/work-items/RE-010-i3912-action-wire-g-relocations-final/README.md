# RE-010 #3912: the last relocation fields of the action-wire windows, slice g of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x4d98720 to 0x53ca100 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 434, 463,817 |
| raw-equal bytes before and after | 425,097, 463,817 |
| raw-equal windows after | 434 |
| fields filled, of 10,832 | 10,832 |
| **predicted without reading the field, all confirmed** | **37** |
| **only read from #115** | **10,795** |
| of these, supported by nothing but operand and destination type | 10,355 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 3 | | body | 1 |
| `got-window-symbol` | 14 | | constant | 116 |
| `jump-table` | 19 | | instance | 1 |
| `plt` | 1 | | nothing else | 10,355 |
|  |  | | peer | 230 |
|  |  | | table | 92 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 416 |
| .rodata | 2,926 |
| function | 6,509 |
| got function | 700 |
| got import | 140 |
| jump table | 111 |
| plt | 28 |
| thread-local | 2 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x50c0f00`: wrong instance: the compiled body belongs to 0x2900900, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x5170230`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x518b5e0`: wrong instance: the compiled body belongs to 0x23cbaa0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x51ad190`: wrong instance: the reused body of 0x15a0230 has another text or table at +12, +23.
- `0x52066a0`: wrong instance: the compiled body belongs to 0x5b5c100, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x53afc70`: wrong instance: the compiled body belongs to 0x59331a0, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x53c9970`: wrong instance: the compiled body belongs to 0x290d480, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).

## Copies whose callees differ

12 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x50c08f0 (0x29002a0), 0x50c7b10 (0x44ba320), 0x50d5ce0 (0x46d6620), 0x50f10e0 (0x5639630), 0x510cde0 (0x2331270), 0x51737a0 (0x286ee50), 0x51a1580 (0x46d3da0), 0x51a1970 (0x46d3950), 0x51a5510 (0x3c25d80), 0x534efc0 (0x286fa30), 0x5382f60 (0x28c0310), 0x53aa8d0 (0x46b45c0).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 96 windows of this
slice. 84 of them name their own compiled function, whose callees were never compared with #115. All 96 are filled, but the compiled
instance is not proven to be the one of #115; they stay open. `RE-010-i3912-action-wire-right-callees-relocations-final/callees-differ.tsv` lists them.

## Limits

- "nothing else" means that no name, constant, table or equal body in the evidence supports the destination beyond its type. A
  source of another instance passes unless a name, a constant or a text gives it away. Before the selection, every window that shares
  its compiled body with another one was compared with it: texts, tables and type names. Every struct, enum and variant name that a
  filled field reaches was also looked up in the sources that the compiled body comes from; windows whose source has another name
  are left out above. A wrong text without such a name, in a body used only once, would not be found by this.
- A jump table without a bounds check in the code is checked by its leading entries only.
- The callee bodies, the data behind the operands and the unwind records are not compared here, and no gate is changed.
- `witnesses.json` and `previous.json` hold the registry as it was at the selection; `--check` does not depend on later changes.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-g-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
