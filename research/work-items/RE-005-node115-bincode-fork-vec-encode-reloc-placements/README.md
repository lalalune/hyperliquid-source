# RE-005 · Linking 13 `Vec<T>` decoders and 6 `encode_to_vec` wrappers

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which references in these bodies can be placed from evidence outside them?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, ThinLTO, overflow
  checks, tikv-jemallocator 0.6.0. The target is parsed, never executed.

## Result

| Bodies | Count | Bytes | State |
| --- | ---: | ---: | --- |
| `Vec<T>` decoders, all fields placed | 8 | 4,981 | raw-equal |
| `Vec<T>` decoders, 1 or 2 fields open | 5 | 3,233 | equal outside 6 fields |
| `encode_to_vec` wrappers, 2 fields open | 6 | 1,957 | equal outside 12 fields |

Of 166 relocations, 148 are placed and 18 stay masked.

The bodies were compiled by two earlier packets,
[vec-decode](../RE-005-i3929-serialization-vec-decode/README.md) and
[encode-to-vec](../RE-005-i3929-serialization-encode-to-vec-and-u8x20/README.md). Both
recompile to the same bytes today, but their windows were missing from
`research/byte-windows*`. This packet registers them, so all 19 are new in the registry.
The seventh encode body, 0x2787fd0, was already registered raw-equal.

## How destinations are chosen

[rebuild.py](rebuild.py) fixes every destination before it reads a measured field.

| Reference | Basis |
| --- | --- |
| Allocator, panic and unwind entries | Pinned [external slots](../RE-002-node115-thinlto-external-slots-link/) |
| u64 decoder | Full-body match, two copies; the copy whose outside call sites enclose the body |
| Refund `Location`, `de/decoder.rs:93:13` | Three equal records; the one shared by the four nearest outside users |
| `RawVec<T>::grow_one`, seven bodies | Slot order, see below |

### Slot order

Many GOT slots lead to equal `grow_one` bodies: 25 for a 96-byte element, for example.
The linker numbers slots by first use in section order.

- The unmatched decoders 0x232c140 and 0x232dae0 are outside the measured set. They
  use slots 0x64e4fe0 and 0x64e5020.
- No outside function before 0x232dae0 uses the slot before the first one or the seven
  slots between them, so measured bodies are their first users.
- The element layouts behind the seven slots fit the eight decoders between the two
  neighbours, in order, in exactly one way. 0x232cfe0 is left over.

The order is not global. An ad hoc scan, not part of this packet, of 7,374 slots found 6,550 of 7,373 adjacent pairs
in increasing first-use order. The rule is applied only to this run.

## Open fields

- `grow_one` in 0x232cfe0, 0x58251a0, 0x58253f0, 0x5825bb0 and 0x5826110. These bodies are
  not first users of a slot, and 16 to 36 slots lead to equal code.
- Element codecs: two calls in each `encode_to_vec` wrapper and one in 0x58253f0. The
  harness uses a stand-in element type, so compiler output does not name the callee.

## Limits

- The small harness emits a 48-byte `grow_one`; the target has the 100-byte form. The
  100-byte body comes from the registered
  [sysroot census](../RE-002-node115-collections-monomorph-census/), with the compiled
  element size and alignment written into its two immediates.
- The element types are known by size and alignment only.
- Five more decoders, matched in the
  [consensus packet](../RE-008-i3926-consensus-bincode-vec-decoders-115/README.md),
  are also missing from the registry. They belong to `consensus` and are not added here.
- The component identity gate stays false.

## Controls

All rejected: 148 fields shifted by 8, 596 other slots, 13 other u64 decoders, 26 other
`Location` copies and 19 single-bit body changes. Tests also reject a wrong element
layout, an ambiguous slot assignment and an earlier outside slot user, and overwrite all
measured fields without changing a destination.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-vec-encode-reloc-placements
python3 -B $p/rebuild.py --check      # committed compiler output
python3 -B $p/rebuild.py --rebuild    # offline recompile, identical outputs required
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_vec_encode_reloc_placements_115
```

Next question: which element types do the open codec calls name?
