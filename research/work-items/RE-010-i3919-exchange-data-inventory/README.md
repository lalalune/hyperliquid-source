# RE-010 #3919 · Which data objects does exchange code reach, and which equal a build? (partial)

- Issue #3919 (exchange). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses throughout.
- Status: observation plus a data inventory. No window is registered and no gate changes. Base commit 7654decf3e.
- Static only. The captured node was read, never run.

The identity gate asks for the lookup tables, globals, vtables and other data of the exchange paths to be compared,
next to the function windows. This packet is the data side of
[the owned function inventory](../RE-010-i3919-exchange-owned-inventory/README.md).

## Method

1. **Users.** [RE-002-node115-data-objects](../RE-002-node115-data-objects/README.md) cuts `.rodata`, `.data.rel.ro`
   and `.data` into objects (objects.tsv.xz), and its scan.py lists every direct RIP-relative reference and jump
   table of every FDE. The scan was rerun here and gave the counts in that packet's log (135,440 ranges, 955,404
   references, 19,974 jump-table candidates). Each user function gets the component of the live registry window
   that holds its start. An uncompared function that the owned inventory counts as exchange is an uncompared
   exchange user. An object is in scope when at least one user is exchange; it is `exclusive` when every user is.
2. **Build equality, three sources.**
   - RE-002's own comparison with 28 harness builds (`equal_bytes` column of objects.tsv.xz).
   - [field-links](../RE-010-i3919-exchange-field-links/README.md) comparison.json keeps, for 17 jump tables of the
     Exchange field visitors, the arm offsets of the compiled object. `data_inventory.py --arms` checks table VA +
     cell = window start + arm for all 553 cells.
   - [link_data.py](link_data.py) reads symbols.json of the three link packets
     ([RE-007-alt-serde-visitor-links](../RE-007-alt-serde-visitor-links/README.md),
     [decoder-links](../RE-010-i3919-exchange-decoder-links/README.md),
     [reader-links](../RE-010-i3919-exchange-reader-links/README.md)). For every data relocation field of a
     rebuilt body these record what the compiled object says is there: jump-table arms, literal bytes, 16-byte
     constants, `&[&str]` tables, panic Locations, and vtables with a digest of each function they name. The
     destination is read from the node operand (P + 4 + rel32, the rule extract.py uses on the object side), and the
     node bytes there are compared with the build description. Pointer slots are compared by what they point at
     (the string, or the code of the named function outside its relocation fields). Window extents come from each
     packet's frozen previous.json, so the result does not move with the registry.

   An object counts as equal through the link packets only when a field starts at the object, covers all of it,
   and no field at the same address disagrees.

The pairing of an object with a build object comes from #115 (the operand of a matched body). The expected content
comes from the build. This is the same kind of evidence as a placed relocation, not a link of our own objects.

## Result

[link-data.json](link-data.json): 5,813 data fields of 984 link-packet bodies (all components).

| Kind | Equal | Differs | Other |
| --- | ---: | ---: | --- |
| jump table | 847 | 0 | |
| 16-byte constant | 884 | 3 | |
| literal bytes | 1,109 | 0 | 406 equal for a prefix only (the build field runs to the end of its section) |
| `&[&str]` table | 991 | 9 | |
| panic Location | 778 | 22 | |
| vtable or object | 725 | 0 | 39 with one pointer to an imported function, not compared |

What differs (listed in offline.log):

- 22 Locations in reader-links JSON readers (exchange windows such as 0x1e0da40 and 0x3f8fb30): the harness
  serde_json has `src/read.rs` line 597 column 9, where #115 has line 570 column 9 (objects 0x64229e8 and 0x647dd08).
  The reader code matches; the harness was built with another serde_json release. This packet changes no window.
- 9 one-string tables in RE-007 windows of action-wire and risk (0x18277e0, 0x184dec0, 0x2fac0c0, 0x2fd4880,
  0x47ff820, 0x4825500): the build string is `struct Cancel with 2 elements`, while #115 has, for example,
  `struct DelayedActionId with 2 elements` at 0x641ec90. Those windows' type names come from stand-in types; their
  labels need a check by those lanes.
- 3 constants at 0x459fb8 in risk windows: the build bytes `data` are not at that address.

[data-inventory.tsv](data-inventory.tsv) and [summary.json](summary.json) list the objects that exchange code reaches
directly:

| Scope | Objects | Bytes | Equal | of which field-links | of which link packets | Open | Open, every user compared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| exclusive | 1,536 | 199,916 | 139,927 | 2,212 | 16,970 | 59,989 | 28,336 |
| shared | 963 | 13,694 | 6,959 | 0 | 563 | 6,735 | 1,566 |

Open exclusive bytes by kind: jump tables 51,636, text 2,433, panic Locations 1,752, Rust vtables 1,568, constants
1,164, string slices 1,152, other 284. 31,653 open exclusive bytes have at least one uncompared exchange user, so
they can close only with those functions. Of the 28,336 bytes whose users are all compared, the jump tables sit mostly
in windows of [RE-008-alt-pair-contexts](../RE-008-alt-pair-contexts/README.md) (12,972 B in 36 tables) and
[RE-008-alt-walked-map-decoders](../RE-008-alt-walked-map-decoders/README.md) (5,712 B in 12 tables). Their harness
objects are not kept, so their arms are not on record. Rebuilding those harnesses and describing them with extract.py
would allow the same check.

## Limits

- Only direct references from code. Objects reached only through other data (a vtable slot naming a vtable, GOT
  entries) are not listed; RE-002 counts those separately.
- Users are decided by the registry at the base commit and by the owned inventory. A later owner move changes
  data-inventory.tsv; rerun data_inventory.py. link-data.json does not depend on the registry.
- For pointer slots, equal means the pointed-at string or code equals the build, not that the address does.

## Reproduce

```sh
(cd research/work-items/RE-002-node115-data-objects && python3 scan.py 4)
python3 research/work-items/RE-010-i3919-exchange-data-inventory/data_inventory.py --arms
python3 research/work-items/RE-010-i3919-exchange-data-inventory/link_data.py --check
python3 research/work-items/RE-010-i3919-exchange-data-inventory/data_inventory.py --check
python3 tools/run_tests.py --only tests/test_exchange_data_inventory_115.py
```

The first command writes work/RE-002-node115-data-objects/refs.pickle, which the inventory needs. The test checks
the manifest, the target digest, the 553 field-links cells, that link_data.py reproduces link-data.json, a negative
control (every reader-links jump table differs when each arm moves by one byte) and the inventory totals.
