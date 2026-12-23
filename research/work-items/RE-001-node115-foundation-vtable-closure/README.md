# RE-001: vtables that hold foundation code, and their slot targets

- Component: `foundation`. Issue: #3906.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation (vtable extents, sizes, alignments and slot targets read from the ELF; registry lookups).
  No window, gate or denominator changes. `total_function_windows` stays null.

The identity gate asks for the component's vtables as well as its functions. This packet lists every Rust vtable in
`.data.rel.ro` that holds at least one first-party (no dependency tag) foundation window, re-derives each from the
ELF, and checks that every slot target is a registered window.

## Result

| Measure | Count |
| --- | ---: |
| vtables listed and re-derived from the ELF | 648 |
| relocated slots (drop + methods) | 701 (24 drop, 677 method) |
| distinct slot targets | 189 |
| slot targets without a registered window | 0 |

Slot targets by registered component: foundation 649, foundation/rust-core 9, foundation/rust-alloc 1,
foundation/vendored-crates 2, abci 34, abci/rust-core 6. The abci slots sit in vtables that also hold a foundation method.

568 of the vtables are `size 0, align 1` with no drop function and one method. The two most shared targets,
`0x2772ff0` (161 vtables) and `0x36cce90` (157), are 25-byte `Visitor::expecting` bodies that pass the 29-byte text
`a map or a sequence of tuples` to the formatter's `write_str` (slot 3 of its `dyn Write` vtable) (disassembly and string bytes in [offline.log](offline.log)).
They are the `&dyn Expected` vtables of the zero-sized map visitor of RE-002-node115-elf-json-small-map, one per
instance.

Negative check: all 145 first-party foundation windows that any `.data.rel.ro` relocation points at lie in a listed
vtable (none is referenced from `.data.rel.ro` outside one).

Open: two functions that RE-001-node115-function-owners leads to foundation are slot targets in `.data.rel.ro` and have
no window: `0x1565360` (255 B, slots `0x63fe5d8`, `0x63fe5e0`) and `0x15d5b00` (430 B, `production.rs:125`, slot
`0x6401300`). Their vtables hold no registered foundation window, so they are not in the list above.

## What this does not show

- The vtable bytes are not rebuilt from source: sizes, alignments and slot order are read from the ELF, not compared
  with a compiled vtable.
- The vtable rule (a relocated or zero word, then a size below 1 MiB and a power-of-two alignment up to 64, then
  relocated slots that point at function starts) can miss a vtable whose first method slot is not a function start.
- Vtables whose only foundation entry is a dependency-tagged window are not listed.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-vtable-closure/verify.py --seed   # rebuild vtables.tsv
python3 research/work-items/RE-001-node115-foundation-vtable-closure/verify.py          # slots.tsv, summary.json
python3 tools/run_tests.py --only tests/test_foundation_vtable_closure_115.py
```

The raw log with every number above is [offline.log](offline.log).

Reseeded after 1a44e1a09a (#11390, RE-001-node115-seqmap-debug) registered four first-party SeqMap Debug
windows (0x2a8d5c0, 0x2a8d650, 0x4e39260, 0x4e39520) reached through the Debug vtables 0x643b628, 0x643b668,
0x649ce50 and 0x649ce90 (size 8, align 8, one method each). `verify.py --seed` adds exactly those four; every
slot target is still registered.

Reseeded after 13d4fcee0a (#3906, RE-001-node115-foundation-node-artifacts-owner) moved node_artifacts windows
from foundation to node-runtime. Fourteen of the moved windows (0x1500a40, 0x1585010, 0x15a0290, 0x15b8ab0, 0x15b8ad0, 0x15b8af0, 0x15b8b10, 0x50d9080, 0x5616b50, 0x57d19b0, 0x5a2f290, 0x5a2f390, 0x5a2f430 and 0x5a2f4d0) are
the only foundation entry of fifteen `size 0, align 1` one-method vtables (0x63fbe90, 0x63fbeb0, 0x63fbed0, 0x63fbef0, 0x63fbf10, 0x63fbf50, 0x63ff5d0, 0x649b8f8, 0x649b918, 0x649b958, 0x649b978, 0x649b998, 0x649b9b8, 0x64a0020 and 0x64a4548). `verify.py --seed` drops exactly those fifteen (645 vtables, 690 slots,
141 first-party foundation windows referenced from `.data.rel.ro`, none outside a listed vtable); every slot target
is still registered. The fifteen vtables are now listed by RE-012-node115-node-runtime-vtable-closure.

Rule corrected and reseeded after a023c2a867 and 17413b316f registered the Debug windows 0x2b47620, 0x4ecf2c0, 0x2e36800
and 0x4e03d60. The old rule read the words `[method] [0, size, align, method..]` as a vtable that starts at the method,
with size 0 and drop glue: 28 rows of the earlier table were such readings of a Debug or lock-name method. The word
after the method is the null drop slot of the next vtable. The corrected rule replaces them with the real headers (31
new, 28 removed) and adds the last method to five others. Check against the ELF: each of the 648 vtable
addresses is the target of a rip-relative field in `.text`, and no `lea` targets one of the 28 removed addresses.
