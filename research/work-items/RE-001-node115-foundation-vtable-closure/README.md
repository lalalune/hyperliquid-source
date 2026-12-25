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
| vtables listed and re-derived from the ELF | 653 |
| relocated slots (drop + methods) | 705 (25 drop, 680 method) |
| distinct slot targets | 194 |
| slot targets without a registered window | 0 |

Slot targets by registered component: foundation 656, foundation/rust-core 10, foundation/vendored-crates 2,
foundation/rust-alloc 1, abci 30, abci/rust-core 6. The abci slots sit in vtables that also hold a foundation method.

568 of the vtables are `size 0, align 1` with no drop function and one method. The two most shared targets,
`0x2772ff0` (161 vtables) and `0x36cce90` (157), are 25-byte `Visitor::expecting` bodies that pass the 29-byte text
`a map or a sequence of tuples` to the formatter's `write_str` (slot 3 of its `dyn Write` vtable) (disassembly and string bytes in [offline.log](offline.log)).
They are the `&dyn Expected` vtables of the zero-sized map visitor of RE-002-node115-elf-json-small-map, one per
instance.

Negative check: all 151 first-party foundation windows that any `.data.rel.ro` relocation points at lie in a listed
vtable (none is referenced from `.data.rel.ro` outside one).

No function that RE-001-node115-function-owners leads to foundation is a `.data.rel.ro` slot target without a window.
`0x15d5b00` (430 B, `production.rs:125`) is now registered
(node115-foundation-production-periodic-15d5b00), and its vtable 0x64012e8 [drop 0x15e04b0, 160, 8, 0x15d5b00] is listed.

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

Revision 2026-12-23 (parser). The test had gone red on main (145 != 141): four new first-party windows
(0x2b47620, 0x4ecf2c0 SeqMap Debug; 0x2e36800, 0x4e03d60 L1Map Debug entries) were referenced from `.data.rel.ro`
outside a listed vtable. A plain reseed listed them as vtables [fmt, 0, 8] at 0x643b660, 0x649ce88, 0x643ba78,
0x64bcc58, but the words show [drop, 56, 8, fmt][0, 8, 8, ...] (e.g. 0x643b648: RELATIVE 0x2776be0, 0x38, 0x8,
RELATIVE 0x2b47620; 0x643b668: 0, 8, 8, RELATIVE 0x2a8d5c0). The old rule read a type's first method as the drop
pointer of a zero-sized vtable whenever the next vtable had no drop function, which leaves that vtable's align word
over. `starts()` now rejects a relocated word that has a valid header both 24 bytes before and 8 bytes after it.
The reseed moves 28 listed vtables 24 bytes back (most to [0, size, align, fmt] of Copy types), joins 0x643ba60 with its
method, and adds 0x643b648, 0x649ce70 and 0x64bcc40: 648 vtables, 697 slots (24 drop, down from 53 of which 29 were
methods), 145 first-party foundation windows referenced, none outside a listed vtable, every slot target registered.
The new drop targets 0x2776be0, 0x4de8a80 (vendored-crates) and 0x5b29190 (rust-core) are registered.
Second reseed the same day, after main registered 0x15d5b00: 649 vtables, 699 slots, 146 first-party windows, none
outside a listed vtable, every slot target registered.
Third reseed the same day, after main registered three `&T` Debug windows (l1map-ref-debug-entries 0x2d49a20,
0x4d99510, 0x4d9aa20): adds the one-method vtables 0x643ba80, 0x64b6a80 and 0x64bcc60 (size 8, align 8); 652 vtables,
702 slots, 149 first-party windows, none outside a listed vtable, every slot target registered.
2026-12-25, after main registered 0x1565360 and 0x1568840 (RE-001-i3906-dec25-production-watched): adds their vtable
0x63fe5b8 [0, 0, 1, 0x1568840, 0x1565360, 0x1565360]; 653 vtables, 705 slots, 151 first-party windows, none outside a
listed vtable, every slot target registered. Added by hand, not with `--seed`; the ELF re-derivation accepts it.
