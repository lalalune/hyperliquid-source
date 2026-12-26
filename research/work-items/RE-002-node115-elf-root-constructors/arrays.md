# RE-002 #3929 · Nested field order in the second root map list

ABCI state roots. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked ELF virtual addresses.

The [constructor census](README.md) asks where the two lists at
`0x2d50298` and `0x2d50200` go. The [map reconstruction](../RE-002-node115-elf-root-maps/README.md)
already explains their layout and the [group reconstruction](../RE-002-node115-elf-root-groups/README.md)
explains the helper. A further question is which *fields* the second list
reaches through the descriptor call at `0x26305ba`. Two distinct
descriptors on that route both name 72-byte receivers. Size and alignment alone cannot
identify the visitor.

## Recovered layout

Offsets below are decimal bytes from a single contiguous deque row. Each
map starts a new row coordinate. The second and third columns are
descriptor address and receiver size. The last column is a direct call
site in the map visitor.

| Map visitor | Key | Value | Value offset | Stride | Call to `0x26304c0` |
|---|---|---|---:|---:|---|
| `0x2d50040` | `0x6451500` 8 | `0x6451528` 72 | 8 | 80 | `0x2d50340` |
| `0x2d54010` | `0x64518c0` 32 | `0x6451730` 64 | 32 | 96 | `0x2d54310` |
| `0x2d54b50` | `0x6451758` 32 | `0x64515c8` 72 | 32 | 104 | `0x2d54e50` |
| `0x2d50f50` | `0x6451618` 20 | `0x64515c8` 72 | 24 | 96 | `0x2d51250` |

For a row at X in the first map, `0x2d502a4` stores X with the key
descriptor, then `0x2d5020c` stores X+8 with the value descriptor. Each
list advances in 16-byte units. The three slices at RSP+64, +80 and
+96 contain keys, values and the singleton count. The helper loads the
second slice through RSI+16 and +24. It loads the next receiver and
descriptor at `0x26305cf` and `0x26305d2`. Its optional constructor
uses descriptor+32. Its visit uses descriptor+24.

1. The relative relocation at `0x6451540` binds the outer value to
   `0x285f1a0`. Its first visit at `0x285f22d` passes X+40 to
   `0x283af20`. Only AL=4 advances the destination by 24 bytes and
   reaches `0x285f264`, which passes X+8 to map `0x2d54010`. Thus
   the higher-address field is visited first.
2. For a new row Y in that map, the second list holds Y+32. The
   relocation at `0x6451748` binds it to `0x285e7e0`. With two
   destination slots, `0x285e838` passes Y+32 to map `0x2d54b50`.
   AL=4 advances the source by 32 and the destination by 24, then
   `0x285e873` passes Y+64 to map `0x2d50f50`.
3. The two sibling maps share the *same* value descriptor and visit
   `0x153e250` through `0x64515e0`. One places the value immediately
   after a 32-byte key. The other leaves four bytes between a 20-byte
   key and the value. The latter also has the same stride as its parent.
   Neither stride nor value size uniquely identifies this path.

Each two-slot visitor preserves AL from its last child on return. The
group's value loop branches to its epilogue at `0x263067b` on AL other
than 4, before the next value or count. This order is conditional on
valid destination shapes, preceding successful visits, nonempty lists
and normally returning callees under the x86-64 System V ABI.

## Replay and limits

[Replay](arrays.py) checks the #115 digest, seven FDE spans, all sixteen
method bindings, and selected operands along the route. It compares the
row LEAs with sizes and alignments read from the descriptors. The
[log](arrays.log) includes instruction bytes and eight rejected changes,
including substitution of the outer visitor for the equally sized
sibling value visitor. The checks use the existing map and group proofs
for loop structure and slice meaning. They do not infer field names,
runtime map contents, tree node offsets or ownership beyond the temporary
pointer lists. The trace stops at the two opaque visitors
`0x283af20` and `0x153e250`. No captured code ran. No new byte credit or gate change. Next resolve the field reads at 0x283af20.

From repository root with the pinned node present, Python 3.14.5 and
Capstone 5.0.7 on macOS arm64, reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`:

```bash
p=research/work-items/RE-002-node115-elf-root-constructors
python3 -B "$p/arrays.py" | diff -u "$p/arrays.log" -
python3 -B -m unittest discover -s tests -p test_root_arrays_115.py
```
