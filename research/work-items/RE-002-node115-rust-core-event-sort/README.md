# RE-002: The f64-and-address event sort of node 115: stable quicksort and drift::sort

- Component: `foundation`, dependency `rust-core` (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 2 complete functions are equal outside relocation fields, and all 28 relocation
  fields resolve equal (callee bodies, data and imports); not linked. The original element type is not known.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

| Function | Start VA | Bytes | Probe build |
| --- | --- | --- | --- |
| `core::slice::sort::stable::quicksort::quicksort` | 0x4e7e930 | 2299 | 3 codegen units |
| `core::slice::sort::stable::drift::sort` | 0x4f5fae0 | 2564 | 2 codegen units |

Total 4863 bytes. They are rustc 1.95.0 stable-sort code for a 32-byte element `(G, Option<[u8; 20]>)`
sorted with `v.sort()`, where `G(f64)` orders by the key `if b >> 63 == 0 { b | 1 << 63 } else { !b }`
of its bits `b` (lib.rs), with `eq`, `partial_cmp` and `cmp` all through that key and marked `#[inline]`.

## Observations

- `packet.py --check` (offline.log): every byte outside relocation fields is equal; 28 fields resolve equal;
  279 one-bit changes and 2 one-byte shifts of the compiled bodies are rejected. No field was filled from the target.
- The quicksort calls `small_sort_general_with_scratch` 0x54223a0 (2197 bytes, registered earlier by another
  packet), `drift::sort` 0x4f5fae0 and other cluster helpers. The plain probe (no feature) compiles that small
  sort to 2213 bytes in every layout tried; with feature `harness` (the stand-in sorts of
  RE-002-i3929-core-sort-layouts in the same crate) and 2 codegen units it compiles to the target 2197 bytes.
  The relocation of that call resolves to the harness build body; records.json marks such fields
  "[body from another codegen-unit layout]".
- The target quicksort keeps the tuple `lt` chaining code (`setb`, `cmove` of 2, `cmp al, 2`). The harness
  own f64 key (eq on raw bits, no `#[inline]`) folds it away and gives a quicksort of 0.96 mnemonic similarity.
  Those builds are not part of this packet.

## Inference and limits

- `G` and the tuple are stand-ins with the target layout and order. The first-party owner of these event rows is
  not identified here (RE-002-i3929-core-sort-layouts calls them "Stamp" events).
- The two registered bodies and the small-sort callee come from different codegen-unit layouts of one source;
  no single build gives all three.
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.

## Reproduce

Needs the ruint 1.20.0 crate in the local cargo registry (`--offline --locked`); the probe library does not use it.

```sh
P=research/work-items/RE-002-node115-rust-core-event-sort
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
