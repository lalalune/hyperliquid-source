# RE-010 #3912: relocation fields of action-wire functions under another owner or a library tag, packet j of i to k

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`.

## Question

`RE-010-node115-action-wire-binary-inventory` counts functions for action-wire that the registry holds under another component or under
a library tag, so slices a to h did not select them. Where do their relocation fields go, and can the windows be filled?

`rows.txt` lists the 272 windows. `rebuild.py --select` shows them to the engine under a mark. **No owner and no tag is changed.**
At the selection the registry had them as:

| component | dependency tag | windows |
| --- | --- | ---: |
| foundation | vendored-crates | 194 |
| action-wire | vendored-crates | 65 |
| foundation | none | 4 |
| exchange | none | 3 |
| abci | none | 2 |
| evm | none | 2 |
| assets | none | 1 |
| risk | none | 1 |

## Result

| | |
| --- | ---: |
| windows, bytes | 272, 1,183,050 |
| raw-equal bytes before and after | 1,103,016, 1,183,050 |
| raw-equal windows after | 272 |
| fields filled, of 22,185 | 22,185 |
| **predicted without reading the field, all confirmed** | **228** |
| **only read from #115** | **21,957** |
| of these, supported by nothing but operand and destination type | 20,456 |

Almost all destinations are read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Each was decoded from its
instruction and is valid for its type. No byte outside a relocation field changed, and every replaced row is kept in `prior_candidate`.

| prediction rule | fields |
| --- | ---: |
| `got-import` | 1 |
| `jump-table` | 227 |

| read fields also supported by | fields |
| --- | ---: |
| constant | 72 |
| nothing else | 20,456 |
| peer | 1,103 |
| table | 326 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 3,847 |
| .rodata | 3,609 |
| function | 11,078 |
| got function | 2,863 |
| got import | 108 |
| jump table | 553 |
| plt | 127 |

## Limits

- "nothing else" means that no name, constant, table or equal body in the evidence supports the destination beyond its type.
- Every struct, enum and variant name that a filled field reaches was looked up in the sources behind the compiled body. Windows of
  `RE-002-node115-deps-wave-operations`, `-requests` and of a Serde census whose probe names a type or variant differently from #115
  are not in this packet; they stay open until a body with the right names is compiled. Windows that share a body with a
  window of another text (Serde readers of two payloads with the same shape) are included when the packet's source has both types.
- The symbols of these bodies are mostly generic library functions without type arguments, so a symbol seldom says which instance is meant.
- A jump table without a bounds check in the code is checked by its leading entries only.
- Callee bodies, the data behind the operands and unwind records are not compared here, and no gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-j-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
