# RE-002 · Rust BTree removal with the L1Map layouts

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the [entry layout carriers](../RE-001-node115-l1map-pairs/README.md)
explain complete removal functions behind the previously observed
[leaf panic blocks](../RE-002-node115-btree-remove-link/README.md)?
The starting clue was the direct call from the 3,046-byte FDE at
`0x1d46180` to the tuple destructor at `0x1c57060`. That destructor also
appears in recursive insertion. Both callers leave this study without
any new credit for the shared destructor.

## Scope and results

The [comparison](comparison.json) measures 74 complete dependency FDEs.
The registry at `88cd94d11` already contained 16 of them. Keep those
IDs and prior unlinked candidates. All 58 additions belong to Rust alloc.

| Measured code | FDEs | Bytes | Equal before | Equal after | Mask bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Balancing helpers, new | 42 | 47,374 | 44,874 | 47,374 | 0 |
| Balancing helpers, prior | 10 | 9,653 | 9,046 | 9,653 | 0 |
| Leaf, unique calls | 3 | 6,200 | 5,985 | 6,200 | 0 |
| Leaf, multiple helper choices | 4 | 8,064 | 7,752 | 8,008 | 56 |
| Leaf, unresolved drop | 15 | 45,388 | 43,471 | 45,331 | 60 |
| Total | 74 | 116,679 | 111,128 | 116,566 | 116 |

Three unique leaf placements at `0x1d51770`, `0x359e040` and
`0x35aec60` match without masks. The 52 measured balancing FDEs
comprise seven bulk_steal_left, 29 bulk_steal_right and 16
merge_tracking_child_edge functions. These and the three leaf placements
account for 63,227 exact bytes. Of the 19 partially linked leaf FDEs,
six had previous registry entries. The 58 additions span 92,440 bytes.
No first-party methods or completion gates change.

## Independent references and controls

1. The [replay](rebuild.py) regenerates the owner crate with the 59
   historical carrier pairs, then takes the addresses of Rust 1.95.0
   BTreeMap::remove_entry specializations in a ThinLTO build. It inspects
   the saved objects without running the probe or node. The 151 compiler
   definitions include 51 leaf methods and 100 balancing helpers.
2. Compare whole compiler sections with same-length .text FDEs within
   2 MiB of the three BTree groups at `0x1c64f90`, `0x34b0ed0` and
   `0x4c37f80`. For discovery, zero only the four-byte RELA fields.
   Retain all matching source aliases, including those with distinct drop
   symbols. Of the 137 earlier leaf witnesses, 31 have full section
   matches outside those fields. Keep all 106 unmatched addresses in
   the report. This search establishes neither type identity nor
   uniqueness outside those layouts and groups.
3. Exclude the [89 earlier raw matches](witnesses.txt) from measurement.
   Verify their target digests, compiler comparisons, frame programs
   and shared references. Matching each complete literal or relocated
   file path with its length, line and column establishes 19 data
   placements per group. Five GOT bindings agree across the groups.
   Check both memory imports by name and internal slots by relocation.
   The [separate drop](../RE-002-node115-l1map-nested-drops/README.md)
   at `0x18929e0` supplies the two additional unwind bindings.
4. Place each fixed operand from the compiler as destination minus
   four minus field VA. All 132 balancing FDEs, including the 80 excluded
   helpers, must match exactly before they can supply a leaf binding.
   Require a single complete destination in the same group across all
   aliases. Check the CIE, CFI instructions, extent, relocated personality
   and all 708 LSDA bytes where applicable. Reject changes of eight
   to each of 1,363 resolved operands, a flipped initial byte and
   one-byte shifts. The fixed fields comprise 474 PC32, 96 PLT32 and
   793 GOTPCREL operands.
5. Keep the remaining 29 PLT32 fields at compiler zero in
   [placed.bin](placed.bin). Four leaves admit 20 total assignments,
   all with consistent repeated calls. One per leaf matches all bytes.
   Their [finite trials](finite-code.bin) use target equality for
   selection and receive no additional credit. For 15 leaves a
   destructor is unresolved. Layout-compatible leaf bodies alone cannot
   identify their value cleanup. In particular the two source aliases
   for the 3,046-byte body cannot select a nested map layout.

## Offline replay

Use the locked allocator inputs and toolchain of the entry comparison.
Run from the repository root with a fresh output directory.

```sh
p=research/work-items/RE-002-node115-btree-removal-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/map-edges/clean2
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py -k btree_removal
```

The [offline log](replay.txt) checks [compiler bytes](unlinked.bin),
both placement archives and the comparison. The parent replay permits a
bijection of compiler symbol hashes and differences in source FDE CIE
backpointers after resolving the CIEs. No such changes were necessary
between the two archived runs. An initial parser rejected the internal
error messages. It now compares the complete relocation-free literals.
A separate replay initially compared Python tuples with JSON lists.
The trial vectors now use lists. Both initial archives already agreed.
