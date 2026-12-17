# RE-002: Which sorted types give node 115 these insertion sorts?

- Component: `foundation` (allocation), dependency `rust-core` (issue 3929)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: complete functions equal outside relocation fields; not linked
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

11 functions are `core::slice::sort::shared::smallsort::insertion_sort_shift_left` for eight element
types. Sizes and counts per type are in offline.log. Three more matched copies, 0x26c7790, 0x26d3cc0 and 0x53ec940, were registered by other shards first and are not claimed here; the 64-byte and 16-byte element types were only in those.

| Element | Key, in comparison order |
| --- | --- |
| 136 and 104 bytes | `u64` at 0, `u64` at 8, fieldless enum at 0x38, `u64` at 0x10, 32 bytes at 0x18 |
| 112 bytes | 32 bytes at 0, `u64` at 0x20, `u64` at 0x28 |
| 32 bytes | descending: one byte at 0, enum of an empty variant (2) and a `bool` |
| 168 bytes | `u64` at 0x48 |
| 168 bytes | `u64` at 0x78, `u64` at 0x70 |
| 224 bytes | `u64` at 0xd0 |
| 56 bytes | `u64` at 0x28 |

## Observations

- All bytes outside the relocation fields are equal, and the fields resolve to the same imports in the
  target (records.json). No field was filled from the target.
- The enum in the 136-byte key is needed for the layout: with a plain `u8` there, rustc puts the 32-byte
  array first.
- Functions with a constant start offset come from the build with one codegen unit, those that keep the
  offset argument from the build with 16.

## Inference and limits

- Names, payload types and the kind of sort call (stable, unstable, map collection) are stand-ins; the
  insertion sort does not tell them apart.
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.
- Open: `0x26c9eb0` (611 bytes) sorts a 16-byte enum with variants `u64`, `A(u64)|B(u64)`, `u64`, empty,
  `u8`, comparing payloads before variants. Neither the derived order nor a hand-written one gave its
  code. It is not claimed, and the attempts are not part of this packet.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-insertion-sorts
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
