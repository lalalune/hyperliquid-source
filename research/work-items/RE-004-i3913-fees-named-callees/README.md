# RE-004 #3913: named callees of the fees fields that were only read from #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
No registry row, owner or gate changes.

## Question

`RE-004-i3913-fees-relocations-final` and `RE-004-i3913-fees-tagged-relocations-final` filled 11,482 fields with the destination that #115 has,
supported by nothing but the type of the field. Is there a second, independent sign that the callee is the one the source names?

## Method

If the evidence of a window names the compiled function behind a field, every other registered function whose evidence names the same mangled
function is asked for its own operand in #115. A witness must have another size than the window, so a copy of the window cannot confirm itself.
Names keep their crate hash. `agreement.json` has one witness per field.

## Result

| | fields |
| --- | ---: |
| filled, supported by the type alone | 11,482 |
| of these, with a recorded callee name | 1,951 |
| **a different function names it and reaches the same address** | **560** |
| a different function names it and reaches an equal body at another address | 185 |
| a different function names it and reaches a body with other code | 51 |
| named, but no other function names it | 1,155 |
| **no recorded name, type alone** | **9,531** |

- **745 fields have a second support now, 10,737 still have none.** 9,531 of those have no name in any evidence file; their packets have to
  be compiled again with the symbols kept.
- The 51 are 13 names, for example `rmp::encode::str::write_str` (0x25e8750, 1,184 bytes, and 0x57cf860, 1,201 bytes) and
  `drop_in_place::<Result<_, serde_json::Error>>` (0x1d92520 and 0x3f1aa60). #115 has several compiled instances of such generic functions, from different codegen
  units, and they differ in code. That explains the difference but does not confirm the field. They count as unsupported.

**Inferred**: that one mangled name stands for one source function in builds of different packets. The name does not fix the instance.

## Reproduce

```sh
python3 research/work-items/RE-004-i3913-fees-named-callees/agreement.py --check
python3 research/work-items/RE-004-i3913-fees-named-callees/agreement.py --self-test
python3 -m unittest tests.test_fees_named_callees_115
```

`--check` finds the fields and names again and decodes both operands from #115. `--self-test` moves the destination, changes the name and takes the next record of the
witness; each is refused. `--write` searches the registry as it is then, so its counts can grow.
