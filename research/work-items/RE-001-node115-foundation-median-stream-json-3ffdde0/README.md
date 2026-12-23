# RE-001 #3906 · Rebuild the JSON reader of MedianStreamTracker at 0x3ffdde0

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
What does the 4,220-byte JSON reader say about the median tracker of a validator stream?

## Observations

- FDE [0x3ffdde0, 0x3ffee5c). Callers: 0x3f4c418 in a `MapAccess::next_value_seed`, 0x3f77683 in a `SeqAccess::next_element_seed` and
  0x3ffd5b4 in the Hip3Schema reader 0x3ffbbf0.
- It is `Deserializer::deserialize_struct` for a derived visitor. The error text is `struct MedianStreamTracker with 3 elements`
  (0x647d798) and the naming function is 0x36cd290.
- Keys are one letter: `v`, `m`, `b`. The list form reads them in the order v (0x3c73440), m (0x4519120), b (0x469b8c0, which goes to
  the BucketGuard reader 0x40a1400). `v` and `b` are required, `m` may be missing.
- `v` is the ring-or-tree map with 48-byte rows and `b` two words, the second one never zero. The result is 56 bytes.

## Result

The struct readers of [RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/) with this struct added
([tracker.rs](tracker.rs)) and one second consumer of the tree ([tree.rs](tree.rs)):

| FDE | Bytes | Raw equal | Equal outside 92 fields | Unwind record |
| --- | ---: | ---: | ---: | --- |
| 0x3ffdde0 | 4,220 | 3,870 | 3,852/3,852 | equal |

Two builds agree. [offline.log](offline.log) ties each of the 92 relocation fields to an import, a function, a constant or a panic
location of the node. All panic locations are equal in file, line and column, with serde_json 1.0.152 (read.rs 570:9).
Functions whose registered label names another stand-in type are marked as such in the log.

## What the code requires

| Variant | Bytes | Instructions (target 868) |
| --- | ---: | ---: |
| [tracker.rs](tracker.rs) as is | 4,220 | 868 |
| `plain`: no type parameter | 4,189 | 863 |
| `alone`: no second consumer of the tree | 4,168 | 821 |

- **The struct is generic over the stream value.** The node has a separate landing pad (0x3ffed72) for calls made after `m` has been
  read, although nothing is dropped there. rustc makes one when `m: Option<V>` has a type parameter, because the visitor is compiled
  once for all V and has to assume that V needs a drop. With a concrete type the two `invalid length` calls share one pad and merge.
  This agrees with the MessagePack readers, where the same name is read with different value types.
- The tree is consumed elsewhere in the same codegen unit, so `IntoIter::dying_next` (0x3904b80) stays out of line and the drop of the
  tree is inlined five times.

## Assumptions and gaps

The 40-byte row value and the one-byte row key are stand-ins with the observed row size. `Read<T, ADDRESS>` fields only have the
layout and call target of the real field. The value type is some type with a zero niche in one register. The names of the caller's
types, the key type of the rows, integrated link and whole-ELF identity stay open.

## Reproduce

Rust 1.95.0, Python 3.12, pyelftools, capstone. Vendored crates only. Nothing is linked or run.

```sh
p=research/work-items/RE-001-node115-foundation-median-stream-json-3ffdde0
c=research/work-items/RE-002-node115-eip7702-recover-authority-143b4a0/rebuild.py
for i in A B; do bash "$p/build.sh" work/ms$i; done
bash "$p/build.sh" work/msC plain; bash "$p/build.sh" work/msD alone     # controls: rebuild.py finds no equal body
python3 -B "$c" "$p" work/ms{A,B} | cmp - "$p/offline.log"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```
