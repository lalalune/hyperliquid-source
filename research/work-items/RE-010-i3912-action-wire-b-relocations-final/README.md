# RE-010 #3912: the last relocation fields of the action-wire windows, slice b of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x24a47c0 to 0x2914290 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 434, 471,129 |
| raw-equal bytes before and after | 426,996, 471,129 |
| raw-equal windows after | 434 |
| fields filled, of 12,802 | 12,802 |
| **predicted without reading the field, all confirmed** | **39** |
| **only read from #115** | **12,763** |
| of these, supported by nothing but operand and destination type | 11,529 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 1 | | body | 1 |
| `got-peer-symbol` | 3 | | constant | 113 |
| `got-window-symbol` | 9 | | nothing else | 11,529 |
| `jump-table` | 19 | | peer | 991 |
| `plt` | 2 | | table | 129 |
| `unique-constant` | 5 | |  |  |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 655 |
| .rodata | 4,113 |
| function | 6,767 |
| got function | 981 |
| got import | 94 |
| jump table | 148 |
| plt | 44 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x25ce030`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x25ce5f0`: wrong instance: the compiled body belongs to 0x23c3080, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x25eacf0`: wrong instance: the reused body of 0x15a0230 has another text or table at +12, +23.
- `0x2747e20`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x2748130`: wrong instance: the compiled body belongs to 0x23c3080, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).

## Copies whose callees differ

20 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x24b47e0 (0x3d59cc0), 0x2699aa0 (0x57cb780), 0x2699d20 (0x57cb780), 0x269fc10 (0x269fa30), 0x2763760 (0x518e0e0), 0x2768e70 (0x46d8280), 0x2770770 (0x51a9130), 0x277eab0 (0x26aede0), 0x27811a0 (0x3d59cc0), 0x28bd780 (0x3c20f20), 0x28befd0 (0x28be0f0), 0x28bfa80 (0x28be570), 0x28c34d0 (0x28c25c0), 0x28c5160 (0x28c43e0), 0x28dca60 (0x241c5b0), 0x28e1580 (0x53ac3c0), 0x28eef60 (0x28ebdf0), 0x28f6cb0 (0x28f3eb0), 0x28fcee0 (0x28fbc00), 0x28fd840 (0x28fc560).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 32 windows of this
slice. 12 of them name their own compiled function, whose callees were never compared with #115. All 32 are filled, but the compiled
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
P=research/work-items/RE-010-i3912-action-wire-b-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
