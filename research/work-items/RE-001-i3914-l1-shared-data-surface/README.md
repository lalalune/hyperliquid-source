# RE-001 #3914: data, jump tables and exception tables used by l1-shared windows

- Component: l1-shared. Issue: #3914.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation. This lists what has to be compared; it compares nothing with rebuilt source. No gate
  or window change.

## Result

The 339 first-party l1-shared windows registered on 2026-12-17 reference 271 distinct data addresses:

| Kind | Addresses |
| --- | ---: |
| `.rodata` (text, constants, jump tables) | 180 |
| panic `Location` records in `.data.rel.ro` | 58 |
| other `.data.rel.ro` | 26 |
| `.data` | 7 |

[records.json](records.json) has every address, every jump-table target and the window list. An address is where
an instruction points; the size of the object there is not established. References through GOT slots are included.

### Jump tables

Ten functions use 19 tables with 1,540 entries. Every target is an instruction boundary in its own function.

| Function | Tables (entries) | Length known from |
| --- | --- | --- |
| `0x1543ce0`, `0x57c3c90` NodeRole from JSON text | 22 | compare before the jump |
| `0x1553730` NodeRole display | 4 | upper bound only |
| `0x27409a0`, `0x41fc6d0`, `0x4d62170` agent `Context` field names | 14 | compare before the jump |
| `0x46f3fc0` chain configuration | 4 | upper bound only |
| `0x1b3e730`, `0x30d1c60`, `0x4975380` MessagePack map decoder | 225, 18, 225, 14 | next table, compare, next table, upper bound |

The three decoder copies have identical targets relative to their own start, in all four tables. "Upper bound"
means the entry after the last one listed does not lead to an instruction of that function.

### Exception tables

44 of the 339 unwind records have an exception table: 249 call sites and 123 landing pads, all inside their
functions. 31 call sites carry an action record and 26 of the 44 tables have a type table; this packet decodes neither.

## Limits

- Nothing here shows that rebuilt source produces the same data or exception tables. That comparison is the open
  part of the data item in #3914.
- Frame instructions in the unwind records are not examined.
- The window list is frozen. Functions without a window add to these totals; see the
  [ownership table](../RE-001-i3914-l1-shared-residual-ownership/README.md).

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-data-surface/verify.py
python3 -m unittest tests.test_l1_shared_data_surface_115
```

Needs Capstone 5.0.7. Five negative controls change a target, an entry count, a call-site count, the address list
and one decoder copy. Output is in [offline.log](offline.log).
