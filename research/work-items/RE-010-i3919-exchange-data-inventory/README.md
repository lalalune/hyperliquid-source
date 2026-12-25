# RE-010 #3919 · Which data objects does exchange code reach, and which equal a build? (partial)

- Issue #3919 (exchange). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses throughout.
- Status: observation plus a data inventory. No window is registered and no gate changes. The inventory was computed at the commit named first in offline.log.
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
     [reader-links](../RE-010-i3919-exchange-reader-links/README.md)) and of [describe/](describe), which
     rebuilds the [pair-contexts](../RE-008-alt-pair-contexts/README.md) and
     [walked-map](../RE-008-alt-walked-map-decoders/README.md) harnesses with their own recipes plus
     `-C save-temps`, and the [serde-field-visitors-2](../RE-007-node115-serde-field-visitors-2/README.md) crate
     with its own `--emit=obj` recipe (describe/build.sh), and describes their 87 registered bodies with the
     reader-links extractor (describe/extract.py; all 87 found again by body digest). [describe2/](describe2) does the same
     for the 8 registered bodies of [RE-009-node115-owned-tree-map-readers](../RE-009-node115-owned-tree-map-readers/README.md),
     rebuilt with that packet's own build.sh (its recipe already passes `-C save-temps`; all 8 found again by body digest). For every data relocation field of a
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

[link-data.json](link-data.json): 6,904 data fields of 1,069 rebuilt bodies (all components).

| Kind | Equal | Differs | Other |
| --- | ---: | ---: | --- |
| jump table | 1,031 | 0 | |
| 16-byte constant | 906 | 3 | |
| literal bytes | 1,248 | 0 | 486 equal for a prefix only (the build field runs to the end of its section) |
| `&[&str]` table | 1,019 | 12 | |
| panic Location | 1,151 | 24 | |
| vtable or object | 973 | 0 | 51 with one pointer to an imported function, not compared |

What differs (listed in offline.log):

- 22 Locations in reader-links JSON readers (exchange windows such as 0x1e0da40 and 0x3f8fb30), and 2 in the describe2
  window node115-owned-tree-400cec0 (offsets 0x2e50 and 0x2ee0, object 0x647dd08): the harness
  serde_json has `src/read.rs` line 597 column 9, where #115 has line 570 column 9 (objects 0x64229e8 and 0x647dd08).
  The reader code matches; the harness was built with another serde_json release. This packet changes no window.
- 9 one-string tables in RE-007 windows of action-wire and risk (0x18277e0, 0x184dec0, 0x2fac0c0, 0x2fd4880,
  0x47ff820, 0x4825500). RE-007 describes these bodies with a build function of another type that has the same code
  (`struct Cancel with 2 elements`, `struct CancelAction with 1 element`). #115 has
  `struct DelayedActionId with 2 elements` and `struct OracleSnapshot with 1 element` there (0x641ec90,
  0x641f150 and copies), which are the names in those windows' labels. So the labels agree with #115; only the build
  description is of a twin, and those string operands cannot be closed from it.
- 3 more come from describe/: the foundation pair-context readers 0x1bca8a0, 0x306f9f0 and 0x48ee840 were built with `struct BoleUserState with 2 elements`, while #115 has
  `struct UserState with 2 elements` (0x641d3e0, 0x6462a70, 0x6497e18).
- 3 constants at 0x459fb8 in risk windows: the build bytes `data` are not at that address.

[data-inventory.tsv](data-inventory.tsv) and [summary.json](summary.json) list the objects that exchange code reaches
directly:

| Scope | Objects | Bytes | Equal | of which field-links | of which link packets | Open | Open, every user compared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| exclusive | 2,120 | 217,555 | 168,048 | 2,212 | 39,623 | 49,507 | 15,468 |
| shared | 1,186 | 18,563 | 8,996 | 0 | 869 | 9,567 | 2,219 |

The table is from a rerun on 2026-12-23 (base commit first in offline.log), after owned-inventory rules 9 to 19 grew the
owned set to 1,335 functions, and with describe2/. The rerun alone (before describe2/) gave 2,120 exclusive objects,
217,555 B, 165,948 B equal, 17,552 open bytes with only compared users (from 1,855 objects, 215,071 B, 166,380 B equal,
9,867 B at the previous run; owner moves turned some exclusive objects into shared ones). describe2/ then closed
2,100 exclusive bytes (13 jump tables and the strings, vtables and Locations of the 8 RE-009 bodies). Open exclusive bytes by
kind: jump tables 32,724, text 9,980, panic Locations 2,040, Rust vtables 2,016, constants 1,296, string slices 1,216,
other 235. 34,039 open exclusive bytes have at least one uncompared exchange user, so they can close only with those
functions. 15,468 open exclusive bytes have only compared users; data-inventory.tsv lists them (`all_users_compared` = yes).
By the evidence packet of their users (offline.log): RE-001-node115-unit-sweep 1,971 B and
RE-002-node115-part-vendored-crates-14-question 1,968 B (jump tables), remaining-relocations 1,593 B (no harness of its
own), RE-002-node115-deps-wave-deployments 1,202 B, field-links 928 B (16-byte constants), RE-010-node115-ledger-delta-json
681 B, counter-json 578 B, and 23 smaller groups.

## Limits

- Only direct references from code. Objects reached only through other data (a vtable slot naming a vtable, GOT
  entries) are not listed; RE-002 counts those separately.
- Users are decided by the registry at the base commit and by the owned inventory. A later owner move changes
  data-inventory.tsv; rerun data_inventory.py. link-data.json does not depend on the registry.
- For pointer slots, equal means the pointed-at string or code equals the build, not that the address does.

## Reproduce

```sh
(cd research/work-items/RE-002-node115-data-objects && python3 scan.py 4)
sh research/work-items/RE-010-i3919-exchange-data-inventory/describe/build.sh work/data-inventory-build
sh research/work-items/RE-010-i3919-exchange-data-inventory/describe2/build.sh work/data-inventory-build2
python3 research/work-items/RE-010-i3919-exchange-data-inventory/data_inventory.py --arms
python3 research/work-items/RE-010-i3919-exchange-data-inventory/link_data.py --check
python3 research/work-items/RE-010-i3919-exchange-data-inventory/data_inventory.py --check
python3 tools/run_tests.py --only tests/test_exchange_data_inventory_115.py
```

The first command writes work/RE-002-node115-data-objects/refs.pickle, which the inventory needs. The second (about
1.9 GB) rewrites describe/symbols.json and describe/previous.json (the third, describe2/ the same; select.py
froze describe2/previous.json from the registry once and is not part of the rerun); the final link of the walked-map binary fails on
the missing `_rjem_*` symbols, as in that packet, after its objects are written. The test checks
the manifest, the target digest, the 553 field-links cells, that link_data.py reproduces link-data.json, a negative
control (every reader-links jump table differs when each arm moves by one byte) and the inventory totals.
