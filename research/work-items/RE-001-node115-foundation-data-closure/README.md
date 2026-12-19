# RE-001: data that first-party foundation code references, and what covers it

- Component: `foundation`. Issue: #3906.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation (operands decoded from the ELF with Capstone; registry lookups). No window, gate or
  denominator changes. `total_function_windows` stays null. Partial: this measures the open data work, it closes none.

The identity gate needs the component's data, vtables and relocations as well as its functions.
[verify.py](verify.py) disassembles all 6,015 registered first-party foundation windows (4,511,214 bytes; component
`foundation`, no dependency tag) and collects every distinct rip-relative operand target that is not a direct call
or jump: 2,966 targets. Each is looked up in the data-window registry (`research/data-windows.json` and shards, any
component), in the [vtable closure](../RE-001-node115-foundation-vtable-closure/README.md), in the code windows and,
for `.got` slots, through the slot's `R_X86_64_RELATIVE` value.

## Result

| Section | Covered | How | Open |
| --- | ---: | --- | ---: |
| `.rodata` | 821 | registered data window | 963 |
| `.data.rel.ro` | 354 | listed foundation vtable | 586 |
| `.got` | 86 | slot holds the address of a registered code window | 13 |
| `.text` | 103 | registered code window | 2 |
| `.data` | 0 | | 33 |
| `.bss` | 0 | | 5 |
| total | 1,364 | | 1,602 |

Open targets by kind (`open_by_kind` in [summary.json](summary.json)):

| Kind | Targets |
| --- | ---: |
| `.rodata` starting with eight printable bytes (log templates, messages, field names) | 623 |
| `.rodata` other bytes (tables, constants) | 340 |
| `.data.rel.ro` panic `Location` (pointer to a `*.rs` path, length, line, column) | 247 |
| `.data.rel.ro` vtable-shaped (zero drop word, relocated word at +24), not in the vtable list | 175 |
| `.data.rel.ro` array of `&str` | 119 |
| `.data.rel.ro` other pointer-and-length words | 37 |
| `.data.rel.ro` other | 8 |
| `.got` slot holding unregistered code | 9 |
| `.got` slot with a dynamic-symbol relocation | 4 |
| `.data` / `.bss` statics | 33 / 5 |
| `.text` address of unregistered code | 2 |

Examples: `0x4315c3` and `0x432625` hold `... SingletonSet could not register ...` and
`... Error updating FileModTimeTracker for ...`; panic Location `0x63f8d58` is used by
`node115-i3906-liner-new-14c3b30`; `.got` slot `0x64df4a0` is used by 623 foundation windows. Full list:
[refs.tsv](refs.tsv) (target, section, status, kind, covering id, number of referring windows, first referrer).

## What this does not show

- Coverage means the target address lies inside a registered window. It does not show that the window starts at
  the object start, or that a whole referenced object is covered.
- Only rip-relative operands are followed. Data reached through a register (array indexing after a `lea`, a pointer
  loaded from another object) is counted only at its first object.
- The kind heuristics are labels for planning, not proof of type. "vtable-shaped" objects are most likely vtables
  of dependency types (no foundation slot), which the vtable closure does not list.
- Code windows that are not registered are not scanned, so this is a floor on foundation data.

## Next steps

Register `.rodata` objects through the compiled-object method of
[RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md); give panic `Location`s and
`&str` arrays data windows from the same builds; classify the 175 vtable-shaped objects.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-data-closure/verify.py   # refs.tsv, summary.json (about 10 s)
python3 tools/run_tests.py --only tests/test_foundation_data_closure_115.py
```

The test compares a replay with the committed tables on ELF facts only (section and kind), so later registrations do
not break it. Raw log: [offline.log](offline.log).
