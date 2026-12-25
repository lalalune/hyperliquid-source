# RE-010 #3912: relocation fields of action-wire functions under another owner or a library tag, packet k of i to k

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules: `RE-001-node115-relocation-engine/README.md`.

## Question

`RE-010-node115-action-wire-binary-inventory` counts functions for action-wire that the registry holds under another component or under
a library tag, so slices a to h did not select them. Where do their relocation fields go, and can the windows be filled?

`rows.txt` lists the 251 windows. `rebuild.py --select` shows them to the engine under a mark. **No owner and no tag is changed.**
At the selection the registry had them as:

| component | dependency tag | windows |
| --- | --- | ---: |
| foundation | vendored-crates | 161 |
| action-wire | vendored-crates | 74 |
| foundation | none | 5 |
| exchange | none | 4 |
| evm | none | 3 |
| abci | none | 2 |
| consensus | none | 2 |

## Result

| | |
| --- | ---: |
| windows, bytes | 251, 1,120,840 |
| raw-equal bytes before and after | 1,042,647, 1,120,840 |
| raw-equal windows after | 251 |
| fields filled, of 22,130 | 22,130 |
| **predicted without reading the field, all confirmed** | **198** |
| **only read from #115** | **21,932** |
| of these, supported by nothing but operand and destination type | 19,786 |

Almost all destinations are read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Each was decoded from its
instruction and is valid for its type. No byte outside a relocation field changed, and every replaced row is kept in `prior_candidate`.

| prediction rule | fields |
| --- | ---: |
| `jump-table` | 181 |
| `unique-constant` | 17 |

| read fields also supported by | fields |
| --- | ---: |
| constant | 95 |
| constant of another release | 2 |
| nothing else | 19,786 |
| peer | 1,804 |
| table | 245 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 3,459 |
| .rodata | 3,890 |
| function | 10,570 |
| got function | 3,430 |
| got import | 206 |
| jump table | 426 |
| plt | 149 |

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
P=research/work-items/RE-010-i3912-action-wire-k-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_action_wire_relocations_final_115
```
