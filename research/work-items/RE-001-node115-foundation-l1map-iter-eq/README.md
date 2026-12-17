# L1Map iterator equality in node #115 (foundation, #3906)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static and offline.

## Result

40 complete functions (72,045 bytes) match one build outside their relocation fields. They are 14
instances of `Iterator::eq_by` over two map iterators: 13 instances occur three times and
the `u32, u64` one once. They are the functions the registered `L1Map::eq` windows of
`RE-001-i3914-l1-map-eq-and-cmp-wave2` call. None had a window before.

`eq_by` is a core function, so the windows carry the `rust-core` dependency tag. The map and
its iterator are inlined into it and are first-party.

## What the match shows

- Iterator: an enum of a deque iterator and a B-tree iterator, with no `#[inline]` on `next`.
- Build: `eq_by` and the B-tree navigation helpers are in different codegen units and are joined
  by ThinLTO. With 1 or 2 units in the user crate `next` stays a call; with 5 or more the
  bodies are 48 to 96 bytes shorter. 3 and 4 units match (`try_units.py`, output in `offline.log`).
- 48-byte value (`0x26be500`, `0x26c01b0`): `Option` of a three-way enum, `Option<u64>`,
  `Option<String>` and two `Option<bool>`. The enum is compared first.
- 64-byte value (`0x26becd0`): a nested struct of a number and a tagged `u32` or
  `(u32, u64)`, then a `u32` and four `u64`. With number and tag directly in the row the
  function is 1,815 bytes instead of 1,812.

## Operands

The 350 relocation fields are not filled in: `bodies.bin` holds the compiler output. Read from
the target, 160 reach `Option::unwrap_failed` through the GOT, 160 point at a `Location` with the
same file, line and column as ours, and 30 are the `bcmp` import.

## Limits

Key and value names are stand-ins. One-byte keys and values may be any type with the same
comparison (`bool` and a two-way enum give the same code). Unwind tables are not compared. The same
source also has unmatched `cmp_by` siblings. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-iter-eq/rebuild.py --check
```
