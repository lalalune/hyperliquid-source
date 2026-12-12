# RE-002 · Rust BTree literal and panic placements

The [linked bytes](linked-code.bin) match 543,116 of 543,116 positions
in 289 complete rust-alloc .text FDEs of Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [raw comparison](linked-comparison.json) retains the original
pre-Wave-20 IDs from `1be086991fa0c2cfed7c72961074473ba3140f56`.
Each placement is fixed before consulting the measured function.
None of the 34 witness functions receives credit in this packet.

| BTree method | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| bulk_steal_left | 83 | 64,966 | 70,584 |
| bulk_steal_right | 35 | 26,842 | 28,715 |
| insert_recursing | 143 | 392,952 | 416,612 |
| merge_tracking_child_edge | 24 | 21,847 | 23,290 |
| do_merge | 4 | 3,709 | 3,915 |
| Total | 289 | 510,316 | 543,116 |

## Choosing address witnesses

The [replay](rebuild.py) checks complete Rust 1.95.0 compiler sections,
symbols, hashes and relocation lists for these methods in the original
[collections](../RE-002-node115-collections-monomorph-census/) and
[ThinLTO](../RE-002-node115-thinlto-import-link/) cohorts. The
earlier independent, finite and reserved witness IDs are excluded.
Of 341 qualifying original entries, six lack enough nearby members
and twelve have unresolved call targets.

Each method has repeated panic Locations and read-only constants.
For instance the same 40-byte internal error string has 151 occurrences.
Each constant is matched by its entire compiler section without
relocations. Each 24-byte Rust Location requires the exact source path,
file length, line, column and RELATIVE path pointer. All possible
addresses for the 27 distinct payloads are retained.

The placement hypothesis is reuse of the same data by nearby
specializations of a method. Within each method the replay sorts
function starts and splits at gaps of 65,536 bytes or more. Runs
containing at least three members use their first and last FDEs only
as independent witnesses. The replay verifies both endpoint digests,
FDE extents and prior relocation comparisons, then resolves the PC32
references to compiler-identified data. For every payload the two
witnesses must agree and the actual target object must match the
compiler evidence. All 17 runs agree on their complete sets of 4–12
payloads. Interior functions can use only these placements.

## Predicting and testing the remaining functions

The [import replay](../RE-002-node115-thinlto-import-link/rebuild.py)
supplies the two allocation error wrappers, native allocator helpers,
named import slots, unwind PLT binding and separate sysroot anchors.
Together these sources predict 5,245 GOTPCREL, 2,893 PC32 and 143 PLT32
fields using the binding minus four minus the field VA. Only zeroed
compiler fields are modified. The replay constructs all 289 predictions
before reading their corresponding target bodies. Each unmasked
comparison then checks the complete target extent and its digest.
Substitution of a different exact copy of the first repeated data
payload invalidates every comparison, changing 1,307 positions.
No candidate search or additional helper credit is included. Original
application type identity, unplaced references, external dependencies
and whole-ELF equality remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-btree-data-link
python3 -B "$packet/rebuild.py" --objects work/target
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

The two local runs used separate locked collections builds through
`--collection-deps` and the existing older compiler object tree
described in the [import evidence](../RE-002-node115-thinlto-import-link/README.md).
The second used `--overlay work/target/w20-unattributed-a` for available
matching compiler filenames. The C wrapper checks used GCC 16.2.1 and
13.3.0. Both runs produced identical bytes and reports. No captured
program ran. The Rust instructions retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
