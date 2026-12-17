# L1Map iterator comparisons in node #115: the remaining shapes (foundation, #3906)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static and offline.

## Result

59 complete functions (106,083 bytes) match one build outside their relocation fields: 7 more
instances of `Iterator::eq_by` (20 functions) and 13 of `Iterator::cmp_by` (39 functions) over
two map iterators. With `RE-001-node115-foundation-l1map-iter-eq` and the earlier `0x4e56dc0`,
every `eq_by` and `cmp_by` called by a window of `RE-001-i3914-l1-map-eq-and-cmp-wave2` now has
a window. None of the 59 had one before.

Both are core functions, so the windows carry the `rust-core` dependency tag. The map and its
iterator are inlined into them and are first-party.

## What the match shows

The map source and the codegen-unit split are those of the `eq` packet. Ordering separates types
that plain equality cannot (`try_types.py`, output in `offline.log`):

- The bytes of the 20-byte-key, 32-byte-key and `u64` maps are ordered as `bool`. With `u8` the
  functions are 1,780, 1,779 and 1,531 bytes instead of 1,795, 1,828 and 1,515.
- String maps exist with a `u8`, a `bool` and a three-way enum.
- The one-byte key of the 48-byte options row has two values. With a three-way enum the function
  is 2,115 bytes instead of 2,099.
- `0x26bca20`: a key of a `u32` and a `u64` in which the `u32` is compared first.
- `0x26bbc70`: an option of a `bool` and a byte, with the empty case in the `bool`.

## Operands

The 520 relocation fields are not filled in: `bodies.bin` holds the compiler output. Read from the
target, 236 reach `Option::unwrap_failed` through the GOT, 236 point at a `Location` with the same
file, line and column as ours, and 48 are the `memcmp` or `bcmp` import.

## Limits

Key and value names are stand-ins. A `bool` may be a two-way enum. Unwind tables are not compared.
No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-foundation-l1map-iter-cmp/rebuild.py --check
```
