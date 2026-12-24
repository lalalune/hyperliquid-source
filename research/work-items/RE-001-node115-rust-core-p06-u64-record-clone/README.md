# RE-001 node #115: derived Clone of a 216-byte u64-keyed map value (partial, not matched)

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Part list rust-core-p06, issue #11390.

**Status: partial. This packet narrows the two functions; it does not match them and registers no window.**

| node115 | bytes | callers (offline.log) |
| --- | ---: | --- |
| `0x5205190` | 1,450 | `BTreeMap::clone_subtree` 0x521c8f0, 0x523b0c0 |
| `0x3916cd0` | 1,450 | `BTreeMap::clone_subtree` 0x3920540, 0x392a5e0; `VecDeque::Iter::fold/try_fold` 0x4509360, 0x450a040, 0x450d2b0, 0x450db20 |

The two bodies are equal after masking addresses and rip displacements (offline.log, "sibling check").

## Observations (disassembly of #115)

- The callers are `clone_subtree` of a `BTreeMap<u64, V>`: leaf node 0x9b0 bytes = parent + 11 x u64 keys + 11 x 0xd8-byte
  values. So `V` is 0xd8 (216) bytes and the function is `<V as Clone>::clone`.
- `V` is a two-variant enum with a niche tag: word 2 at +0 selects variant "Old" (payload at +8), anything else is the
  dataful variant "New" (payload at +0, first field a 16-byte value with a 0/1 tag word).
- Both payloads share a 0xb8-byte block (offsets in the block): 16-byte tagged u64 @0x0; 32-byte plain copy @0x10;
  `Vec<u64>` (cap, ptr, len) @0x30 followed by a 16-byte copy @0x48; `Option<Inner>` @0x58 with the niche in the Vec
  capacity, Inner = `Vec` of 32-byte align-8 elements (the size check compares with 0x7ffffffffffffff8, not isize::MAX)
  + u64 + 20 bytes; u64 @0x90; u64 @0x98; byte @0xa0; 17-byte copy @0xa1; byte @0xb2.
  New adds 16-byte copies at +0xb8 and +0xc8; Old adds a u64 at +0xc0 and a u16 at +0xc8 (enum offsets).
- Every field is loaded before the next allocation call and kept on the stack. With a `noalias` reference LLVM
  sinks those copies past the calls instead, so the shared block is probably not `Freeze` (it holds interior mutability).

## Inferences (probe)

`probe/rec/src/lib.rs` is a layout-equivalent stand-in. Field names and exact types are placeholders, not the node's;
compile-time asserts pin the offsets. Lengths of `<rec::Rec as Clone>::clone` as the model was refined (only the
last row is reproduced by offline.log; the earlier rows were intermediate builds and are not evidence):

| change | probe length |
| --- | ---: |
| first sketch, repr(C) | 1,278 |
| nested shared block, repr(Rust) niche order | 1,469 |
| 32-byte field as a Copy struct | 1,313 |
| `Cell` in the shared block (not Freeze) | 1,494 |
| 17-byte field as a Copy struct | 1,397 |
| Inner elements `[u64; 4]` (align 8) | 1,429 |
| Inner `n` declared before the Vec | **1,457** (node 1,450) |

The layout is forced by rustc field ordering (alignment group, then largest niche, then declaration order); that is why
the probe needs a nested block, a `NonZeroU64` at @0x90 and a `(NonZeroU64, u64)` at +0xb8.

## Unknowns and next step

- The node copies Old's first 16 bytes as two scalar moves; the probe uses one SSE move. `Option<u64>`, a Copy newtype,
  a two-payload enum, `{repr(u64) enum, u64}`, two separate 8-byte fields and moving the field out of the shared block
  did not change this. Register allocation also differs (the node keeps 0x7ffffffffffffff8 in r15).
- The owner type is unknown: no strings, and the callers are generic std code. Next: follow the callers of
  `0x521c8f0` / `0x3920540` to the owner of the map and take the real field types from there.

## Reproduce

    bash research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/build.sh OUT
    bash research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/compare.sh OUT
    python3 research/work-items/RE-001-node115-rust-core-p06-u64-record-clone/callers.py 0x5205190 0x3916cd0
