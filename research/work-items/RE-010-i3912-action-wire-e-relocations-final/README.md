# RE-010 #3912: the last relocation fields of the action-wire windows, slice e of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x43d0db0 to 0x4690720 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 435, 358,425 |
| raw-equal bytes before and after | 331,093, 358,425 |
| raw-equal windows after | 435 |
| fields filled, of 7,154 | 7,154 |
| **predicted without reading the field, all confirmed** | **15** |
| **only read from #115** | **7,139** |
| of these, supported by nothing but operand and destination type | 6,971 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 2 | | nothing else | 6,971 |
| `got-window-symbol` | 1 | | peer | 93 |
| `jump-table` | 11 | | table | 75 |
| `window-symbol` | 1 | |  |  |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 659 |
| .rodata | 1,320 |
| function | 3,832 |
| got function | 1,130 |
| got import | 118 |
| jump table | 86 |
| plt | 9 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x4440d80`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x4441090`: wrong instance: the compiled body belongs to 0x23c3080, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x44c4cb0`: wrong instance: the compiled body belongs to 0x29aba80, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x44d4580`: wrong instance: the reused body of 0x2d42e70 has another text or table at +119, +216.

## Copies whose callees differ

16 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x44983a0 (0x25dad80), 0x44b2ac0 (0x28bf450), 0x44b3e20 (0x28c0310), 0x44b41f0 (0x28c06e0), 0x44b81c0 (0x28ffab0), 0x44b83e0 (0x28ff740), 0x44b89e0 (0x29002a0), 0x44b8d10 (0x29000d0), 0x44b9580 (0x2901520), 0x44b9e90 (0x2900d90), 0x44be270 (0x29076f0), 0x44beb10 (0x2908140), 0x44beca0 (0x2907e80), 0x45347a0 (0x3d59cc0), 0x468bfe0 (0x28772a0), 0x468c320 (0x2877990).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 81 windows of this
slice. 65 of them name their own compiled function, whose callees were never compared with #115. All 81 are filled, but the compiled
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
P=research/work-items/RE-010-i3912-action-wire-e-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
