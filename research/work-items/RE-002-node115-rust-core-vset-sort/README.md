# RE-002: Which comparator gives node 115 the set-membership stable-sort cluster?

- Component: `foundation`, dependency `rust-core` (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 4 complete functions are equal outside relocation fields, and all 39 relocation
  fields resolve equal; not linked. The cluster quicksort and `drift::sort` are not matched.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

| Function | Start VA | Bytes |
| --- | --- | --- |
| `core::slice::sort::shared::pivot::median3_rec` | 0x435c210 | 2059 |
| `core::slice::sort::shared::smallsort::insert_tail` | 0x4362d10 | 1427 |
| `core::slice::sort::shared::smallsort::sort4_stable` | 0x43679d0 | 3299 |
| `core::slice::sort::shared::smallsort::small_sort_general_with_scratch` | 0x43b9380 | 2125 |

Total 8910 bytes. They are rustc 1.95.0 stable-sort code for a 32-byte element and this comparator:

```rust
v.sort_by_key(|&Vs { a, n }| (!s.contains(&a), Reverse(n), a)) // s: &BTreeSet<[u8; 20]>
```

## Observations

- `median3_rec` 0x435c210 recurses with strides `n8 * 4 * 32` and `n8 * 7 * 32`: the element is 32 bytes.
- Its comparator loads the closure capture (B-tree root at [[r8]], height at [[r8]+8]) and walks nodes whose
  len is at 0xe6 and whose keys are 20-byte records from offset 8, compared by `memcmp(.., 0x14)`, with no
  values: a `BTreeSet` of 20-byte keys. The element address is at offset 0 (16 + 4 bytes copied), a u64 at 0x18.
- The key temporaries hold the u64 at +0, a flag byte at +8 and the address at +9 (a key tuple of bool, u64,
  20 bytes). Order: flag false first, then the u64 with `setb` on swapped operands (descending), then
  `memcmp of the addresses.
- The target copies the element address and u64 before the set search. Of the comparator spellings tried,
  only the by-value pattern `|&Vs { a, n }|` gave the identical `median3_rec`; reading `x.a` through the
  reference, or `let a = x.a` alone, changes the code. Those attempts are not part of this packet.
- `tools/packet.py --check` (offline.log): every byte outside relocation fields is equal; 39 fields resolve
  equal; 516 one-bit changes and 4 one-byte shifts of the compiled bodies are rejected. No field was filled
  from the target.

## Inference and limits

- `Vs`, `Ad` and the `repr(C)` layout are stand-ins that give the target layout; the original type names are not
  shown by this code. The first-party caller (the driftsort entry at 0x36ea3e0 and its user) is not identified here.
- Not claimed: quicksort 0x42fedf0 (6266 bytes) and `drift::sort` 0x3e1cc70 (5278 bytes) of the same cluster.
  With 16, 1 and 4 (merged) codegen units the compiled quicksort and `drift::sort` inline differently from the
  target (the target `drift::sort` calls the quicksort from four sites). Those builds are not part of this packet.
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.

## Reproduce

Needs the ruint 1.20.0 crate in the local cargo registry (`--offline --locked`); the probe library does not use it.

```sh
P=research/work-items/RE-002-node115-rust-core-vset-sort
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
