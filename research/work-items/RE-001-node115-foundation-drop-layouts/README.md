# Drop glue of 22 record layouts in node #115 (foundation, #3906)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static and offline.

## Result

88 complete functions (12,421 bytes) equal `drop_in_place` glue compiled by Rust 1.95.0 from 20 model
types, outside their relocation fields. Two types match twice, in two codegen-unit groupings. 10,799
bytes are equal as they stand; the other 1,622 lie in 454 relocation fields. None of the 88 had a
window before. Drop glue is core code, so the windows carry the `rust-core` dependency tag.

## What is modelled

`probe/node.rs` holds layouts, not recovered source. Each type reproduces the offsets, element sizes,
empty cases and drop order seen in the target. Names and meanings are unknown, and so are fields that
need no drop. Fields whose drop is a call are opaque stand-ins: the match shows that a function is
called there and whether it can unwind, not which type it drops. `probe/base.rs` is the allocator of
tikv-jemallocator 0.6.0 reduced to its four entry points.

Observations:

- The L1Map is 32 bytes: the flat vector is followed by one more word, and the tree starts at +8.
- The 648-byte rows at `0x5b10f10` are dropped by `0x5b13310`, itself one of the sixteen 185-byte functions.
- The 97-byte functions return early when a 32-bit field at +0x100 is 1,000,000,000, the empty value of
  an optional `Duration` or `Instant`.

## Operands

`bodies.bin` holds the compiler output with its fields unfilled. Read from the target, all 219 `_rjem_sdallocx`
fields reach `0x635de30`, all 51 `_Unwind_Resume` calls `0x63f0a50` and all 35 `panic_in_cleanup` fields
`0x1680cab`. Destinations of the other 149 fields are recorded but their bodies are not compared here.

## Build dependence

Three builds of the same file are used: 1 unit, 16 units, and 16 units with extra users of the map
iterators. No single build gives all 88 (`try_units.py`, output in `offline.log`): the best give 74.

## Not solved

- `0x27757f0` and five copies (209 bytes): the vector capacity is read again after the row loop; the closest
  model keeps it in a register (204 bytes, which matches sixteen other functions).
- `0x2315db0` (203 bytes): same size and instructions, the two map cases are laid out in the other order.

Unwind tables are not compared. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-foundation-drop-layouts/rebuild.py --check
```
