# RE-010 #3912: the last relocation fields of the action-wire windows, slice c of a to h

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

The registered first-party action-wire windows from 0x2914290 to 0x35c1ff0 equal #115 outside their relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 436, 709,315 |
| raw-equal bytes before and after | 665,256, 709,315 |
| raw-equal windows after | 436 |
| fields filled, of 11,691 | 11,691 |
| **predicted without reading the field, all confirmed** | **260** |
| **only read from #115** | **11,431** |
| of these, supported by nothing but operand and destination type | 10,091 |

Almost all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was
decoded from its instruction and is valid for its type: calls and code pointers reach the start of a function or a `.plt` stub, GOT
fields a relocated slot, jump tables instructions of the window. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-peer-symbol` | 4 | | body | 3 |
| `got-window-symbol` | 8 | | constant | 838 |
| `jump-table` | 151 | | nothing else | 10,091 |
| `plt` | 1 | | peer | 293 |
| `unique-constant` | 96 | | table | 206 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 2,212 |
| .rodata | 3,026 |
| function | 5,298 |
| got function | 636 |
| got import | 120 |
| jump table | 357 |
| plt | 42 |

## Windows left out

These rows are not changed; their field bytes stay open until a body with the right content is compiled.

- `0x2921010`: wrong instance: the reused body of 0x2d42650 has another text or table at +87, +222.
- `0x2935220`: wrong instance: the compiled body belongs to 0x542bad0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).
- `0x2940140`: wrong instance: the reused body of 0x282ffe0 has another text or table at +20.
- `0x2edfcf0`: wrong instance: the reused body of 0x28bb280 has another text or table at +40, +76.
- `0x2fac0c0`: wrong type name: the compiled source reads a struct Cancel, #115 a struct DelayedActionId (+163, +205).
- `0x302eba0`: wrong instance: the compiled body belongs to 0x18a66f0, and #115 has another function behind a call here (RE-001-node115-operand-content-audit, reuse.tsv).

## Copies whose callees differ

17 windows reuse the compiled body of another window although a function they call has other code there. The body is the same
and the owner's decision counts such copies, but the instance that was compiled is not the one in #115. No text or table differs.
Window and source window:

0x2915ec0 (0x46d3950), 0x2916310 (0x46d3da0), 0x291dcc0 (0x3c25d80), 0x291e340 (0x51a58f0), 0x29aabd0 (0x44b0e30), 0x29aad30 (0x44b0c90), 0x2a82a30 (0x2a825c0), 0x2bd0ef0 (0x2bc95f0), 0x2bdced0 (0x2bdcb70), 0x2bdd0d0 (0x2bdcd70), 0x2c9de10 (0x18a3bd0), 0x2ee21c0 (0x29071e0), 0x2f10d70 (0x29032d0), 0x2f122b0 (0x29071e0), 0x302c170 (0x18a3bd0), 0x31ed0f0 (0x18edd30), 0x34acdc0 (0x3d59cc0).

**Correction.** The list above is not complete. `RE-001-node115-operand-content-audit` finds a callee with another body in 18 windows of this
slice. 0 of them name their own compiled function, whose callees were never compared with #115. All 18 are filled, but the compiled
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
P=research/work-items/RE-010-i3912-action-wire-c-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
