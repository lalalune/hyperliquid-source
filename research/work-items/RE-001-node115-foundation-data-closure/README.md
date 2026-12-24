# RE-001: data that first-party foundation code references, and what covers it

- Component: `foundation`. Issue: #3906.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation (operands decoded from the ELF with Capstone; registry lookups). No window, gate or
  denominator changes. `total_function_windows` stays null. Partial: this measures the open data work, it closes none.

The identity gate needs the component's data, vtables and relocations as well as its functions.
[verify.py](verify.py) disassembles all 6,406 registered first-party foundation windows (4,689,415 bytes; component
`foundation`, no dependency tag) and collects every distinct rip-relative operand target that is not a direct call
or jump: 3,084 targets. Each is looked up in the data-window registry (`research/data-windows.json` and shards, any
component), in the [vtable closure](../RE-001-node115-foundation-vtable-closure/README.md), in the code windows and,
for `.got` slots, through the slot's `R_X86_64_RELATIVE` value. Numbers below are for the registry on 2026-12-24
(first run 2026-12-18: 6,015 windows, 2,966 targets, 1,364 covered; see [offline.log](offline.log)), refreshed after
[RE-001-node115-foundation-expected-vtables](../RE-001-node115-foundation-expected-vtables/README.md) registered 50 `Expected` vtables, and again after
[RE-001-node115-foundation-single-slot-vtables](../RE-001-node115-foundation-single-slot-vtables/README.md) registered 50 single-method vtables and
[RE-001-node115-foundation-once-vtables](../RE-001-node115-foundation-once-vtables/README.md) 15 `Once` closure vtables
(the scanned set is smaller because 64 serde monomorph windows now carry the `vendored-crates` tag), and again on main after the parts registered 101 more foundation windows and other sessions added `.rodata` data windows (open `.rodata` 916 -> 690; vtable-shaped objects not in the vtable list rose 9 -> 17 because the new windows reference them). Last refresh 2026-12-23 (run 16) after main registered 64 more foundation windows, after [RE-001-node115-foundation-empty-hash-tables](../RE-001-node115-foundation-empty-hash-tables/README.md) registered six empty `HashMap` tables (two rows each: start and +16 half, the +16 half was counted as vtable-shaped), and after the once-vtables packet took four more `Once` closure vtables (15 -> 19): vtable-shaped 17 -> 9, total open 856 -> 872 (`.rodata` open rose 690 -> 722 with the new referrers). Refresh 2026-12-24 (run 17) after [RE-001-node115-foundation-serde-name-arrays](../RE-001-node115-foundation-serde-name-arrays/README.md) (8 `&str` arrays) and [RE-001-node115-foundation-debug-drop-vtables](../RE-001-node115-foundation-debug-drop-vtables/README.md) (13 `dyn Debug` vtables with drop glue): pointer-and-word 27 -> 14, `&str` arrays 52 -> 47 (the scan grew by 17 windows and 14 targets), total open 872 -> 860.

## Result

| Section | Covered | How | Open |
| --- | ---: | --- | ---: |
| `.rodata` | 1,067 | registered data window | 728 |
| `.data.rel.ro` | 955 | registered data window (918) or listed foundation vtable (37) | 74 |
| `.got` | 90 | slot holds the address of a registered code window | 15 |
| `.text` | 112 | registered code window | 2 |
| `.data` | 0 | | 36 |
| `.bss` | 0 | | 5 |
| total | 2,224 | | 860 |

All panic `Location` targets are now covered: the 247 `base/src` records by
[RE-001-node115-foundation-base-src-locations](../RE-001-node115-foundation-base-src-locations/README.md) and the 157
dependency records by [RE-001-node115-foundation-dependency-locations](../RE-001-node115-foundation-dependency-locations/README.md); one std record, `0x63fe278`, is registered by storage.

Open targets by kind (`open_by_kind` in [summary.json](summary.json)):

| Kind | Targets |
| --- | ---: |
| `.rodata` starting with eight printable bytes (log templates, messages, field names) | 494 |
| `.rodata` other bytes (tables, constants) | 234 |
| `.data.rel.ro` vtable-shaped (zero drop word, relocated word at +24), not in the vtable list | 9 |
| `.data.rel.ro` array of `&str` | 47 |
| `.data.rel.ro` other pointer-and-length words (task and future vtables, `&str` records) | 14 |
| `.data.rel.ro` other (pointer arrays) | 4 |
| `.got` slot holding unregistered code | 11 |
| `.got` slot with a dynamic-symbol relocation | 4 |
| `.data` / `.bss` statics | 36 / 5 |
| `.text` address of unregistered code | 2 |

Examples: `0x4315c3` and `0x432625` hold `... SingletonSet could not register ...` and
`... Error updating FileModTimeTracker for ...`; panic Location `0x63f8d58` (std `sync/once.rs`) is used by
`node115-i3906-liner-new-14c3b30`; `.got` slot `0x64df4a0` is used by 674 foundation windows. Full list:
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
[RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md); give the remaining
`&str` arrays data windows from the same builds; pair the remaining 9 vtable-shaped objects (two `fmt::Write` vtables, slots in unregistered code, and two rows refused or unlabelled; see [RE-001-node115-foundation-once-vtables](../RE-001-node115-foundation-once-vtables/README.md)).

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-data-closure/verify.py   # refs.tsv, summary.json (about 10 s)
python3 tools/run_tests.py --only tests/test_foundation_data_closure_115.py
```

The test compares a replay with the committed tables on ELF facts only (section and kind), so later registrations do
not break it. Raw log: [offline.log](offline.log).
