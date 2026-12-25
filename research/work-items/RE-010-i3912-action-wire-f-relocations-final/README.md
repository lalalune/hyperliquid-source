# RE-010 #3912: the last relocation fields of the action-wire windows, slice f of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x4690720 to 0x4d98720 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 431, 726,494 |
| raw-equal bytes before and after | 672,669, 726,494 |
| raw-equal windows after | 431 |
| fields filled, of 14,626 | 14,626 |
| **predicted without reading the field, all confirmed** | **336** |
| **only read from #115** | **14,290** |
| of these, supported by nothing but operand and destination type | 11,809 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 39 | | body | 10 |
| `got-peer-symbol` | 5 | | constant | 1,299 |
| `got-window-symbol` | 24 | | nothing else | 11,809 |
| `jump-table` | 164 | | peer | 919 |
| `plt` | 1 | | table | 253 |
| `unique-constant` | 102 | |  |  |
| `window-symbol` | 1 | |  |  |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 1,999 |
| .rodata | 4,223 |
| function | 5,979 |
| got function | 1,669 |
| got import | 263 |
| jump table | 417 |
| plt | 76 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x46b2bd0`: wrong instance: the compiled body belongs to 0x28e0030, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x46c6960`: wrong instance: the compiled body belongs to 0x28fa5f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x46d3550`: wrong instance: the reused body of 0x46cd0c0 has another text or table at +20, +104.
- `0x46e1690`: wrong instance: the compiled body belongs to 0x2dd30f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x47ff820`: wrong type name: the compiled source reads a struct Cancel, #115 a struct DelayedActionId (+163, +205).
- `0x48199e0`: the source that compiled this body has another name than #115 for enum OutcomeSubDeployerActionVariant.
- `0x487a6d0`: wrong instance: the compiled body belongs to 0x18a66f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x4d6bb50`: wrong instance: the compiled body belongs to 0x23c3270, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x4d7e460`: wrong instance: the compiled body belongs to 0x24a5c50, and #115 has another text or object here (RE-001-node115-operand-content-audit, reuse.tsv).

## Copies whose callees differ

12 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x46aefe0 (0x44a0eb0), 0x46b1970 (0x53a91d0), 0x46b1e60 (0x53a96c0), 0x46b2f80 (0x28e03e0), 0x46b8800 (0x28e6930), 0x46bf3a0 (0x28e9920), 0x46c1870 (0x28e9920), 0x46c9b70 (0x25e58e0), 0x4acfff0 (0x18edd30), 0x4c33480 (0x3d59cc0), 0x4d81e00 (0x36aef70), 0x4d89700 (0x36aef70).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 30 windows of this
slice. 18 of them name their own compiled function, whose callees were never compared with #115. All 30 are filled, but the compiled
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
P=research/work-items/RE-010-i3912-action-wire-f-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
