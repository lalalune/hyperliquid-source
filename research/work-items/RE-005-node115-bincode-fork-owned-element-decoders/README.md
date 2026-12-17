# RE-005 · Six container decoders whose elements own heap data

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: do the remaining unmatched neighbours of the `Vec<T>` decoders follow from the
  same bincode-fork source once the elements need dropping?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, ThinLTO, overflow
  checks, tikv-jemallocator 0.6.0. The target is parsed, never executed.

## Result

All six compiled bodies (4,086 B) equal the complete target FDE outside relocation fields.

| Target | Bytes | Function | Units | Placed |
| --- | ---: | --- | ---: | ---: |
| 0x232b4e0 | 885 | `BTreeSet<T>` decode, `T` a 20-byte newtype | 16 | 6 of 10 |
| 0x232c140 | 635 | `Vec<T>` through an element function, `T` two `Box<[u8]>` | 1 | 10 of 13 |
| 0x232dae0 | 591 | `Vec<T>` decode, `T` two `Arc` | 16 | 12 of 16 |
| 0x5824570 | 716 | `Vec<T>` through an element function, `T` a 400-byte row | 16 | 13 of 16 |
| 0x5824f20 | 626 | `Vec<T>` through an element function, `T` two `Arc` | 16 | 11 of 15 |
| 0x5825670 | 633 | `Vec<T>` through an element function, `T` two `Box<[u8]>` | 16 | 9 of 13 |

None is raw-equal: 61 of 83 relocations are placed and 22 stay masked.

0x232c140 and 0x5825670 were matched at the same time by
[another packet](../RE-005-i3907-serialization-drop-and-vec-decode-wave1/README.md), which holds
their registry rows. It places their drop-helper calls; this one places the `Location` and, in
0x232c140, `grow_one`. The other four rows come from here.

"Units" is the harness codegen-unit count that gives the target form. It shows which helpers
were out of line, not how the original crate was divided.

## Findings

- `<Vec<T> as Drop>::drop` and `BTreeMap::IntoIter::dying_next` are separate calls in
  the target. The harness reproduces that when two codegen units use them.
- The `Arc` element needs a payload whose destructor can unwind. Without one the
  compiler drops the `panic_in_cleanup` landing pads seen in the target.

## How destinations are chosen

[rebuild.py](rebuild.py) fixes every destination before it reads a measured field.

| Reference | Basis |
| --- | --- |
| Allocator, panic, unwind, `memcpy`, `memcmp` | Pinned [external slots](../RE-002-node115-thinlto-external-slots-link/) |
| u64 decoder | Full-body match, two copies; the copy with the nearest outside call site |
| Refund `Location` | Equal records; the one with the nearest outside user |
| `grow_one`, 400-byte element | Only one slot leads to the compiled body |
| `grow_one`, 0x232c140 and 0x232dae0 | [Slot order](../RE-005-node115-bincode-fork-vec-encode-reloc-placements/README.md#slot-order), anchored only on 0x232dd30 |

"Nearest" requires an outside reference within 0x4000 bytes and every other copy more than
0x400000 away. The enclosing-range rule of earlier packets cannot serve 0x232b4e0, which is
the first caller of its u64 decoder.

The slot run ends at 0x232dd30, the one decoder here still unmatched. Going down from it,
ten slots lead to `grow_one` bodies, and the layouts fit the decoders in exactly one way.

## Open fields

- 20 calls to helpers of the element types: drop glue, `Vec` drop, `insert_entry`,
  `dying_next` and element decoders. Several equal copies exist for most of them.
- A single equal body is not evidence either. The only body equal to the compiled
  `dying_next` is 0x153c200, but 0x232b4e0 calls 0x2447f90. Both are 938 bytes with the same
  node layout and a different block order. That rule was tried and dropped.
- `grow_one` in 0x5824f20 and 0x5825670: 46 and 72 slots lead to equal code.

## Limits

- Element types are stand-ins known by size, alignment and drop behaviour. Their names,
  fields and owning crates are not established.
- 0x232dd30 (605 B) is not matched. Harness variants reach the same instruction sequence
  with another stack-slot order.
- The component identity gate stays false.

## Controls

All rejected: 61 fields shifted by 8, 283 other slots, 6 other u64 decoders,
12 other `Location` copies and 534 single-bit body changes. Tests also reject a wrong element
layout and an earlier outside slot user, and overwrite all measured fields without changing a
destination.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-owned-element-decoders
python3 -B $p/rebuild.py --check      # committed compiler output
python3 -B $p/rebuild.py --rebuild    # offline recompile, identical outputs required
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_owned_element_decoders_115
```

Next question: what stack layout makes 0x232dd30 share one slot between the length result
and the pushed value?
