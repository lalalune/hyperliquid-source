# RE-002 · L1Map tree insertion callees

The [raw comparison](linked-comparison.json) verifies 58,576 bytes
across fourteen Rust alloc insert_recursing
FDEs in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These are inner callees. The fourteen outer calls in the
[L1Map pair packet](../RE-001-node115-l1map-pairs/README.md) remain
disjoint witnesses with their earlier comparison status. Neither the
outer calls nor any finite trial receives new byte credit here.

| Cleanup placement basis | FDEs | Exact bytes |
|---|---:|---:|
| Unique compatible tuple | 5 | 20,920 |
| Relative section order of matching pairs | 8 | 33,472 |
| Only compatible later section | 1 | 4,184 |

## Reconciliation with the parallel comparison

The [recursive insertion comparison](../RE-002-node115-l1map-recursion/README.md)
merged separately in #8309. Its five exact 4,184-byte bodies in this set
retain their prior evidence. Its nine two-choice rows now have placements
from the independent element and tuple comparisons below. Those rows
add 37,656 fully matched bytes and resolve 36 previously unequal bytes.
The IDs here refer to the same intervals at `de9fee494`. Preserve the
original nine candidates with their unresolved fields in the registry.

## Independent prediction

Use the Rust 1.95.0 compiler harness and licensed dependencies in
`c738dde33bb0d97f1448986ed7d9a39e274a4d53` from #8298. The 393-byte
outer VacantEntry source has two unlinked aliases. Resolving by
unlinked digest alone failed the symbol consistency check. Use its
recorded compiler name and complete relocation geometry, then follow
its external reference into a separate object. Require all fourteen
references to the same [4,184-byte source section](source-code.bin).
Every outer function must independently reproduce its earlier hash,
FDE length and non-relocation bytes.

Each outer caller supplies the inner start, the external drop target,
the allocation-error GOT slot and the node.rs line 670 column 9
Location. Verify that Location against the compiler's complete file
path and metadata. The eight inner Locations always have the same
relative positions around it. Check literal and corresponding Location
occurrence counts, then predict each literal by its Location's rank
in ascending address order. The merged 32-byte literal is unique.
The remaining imports use separate sysroot anchors, original allocator
bindings, named GOT slots and the unwind PLT address.

Capstone 5.0.7 disassembles separate drop FDEs. Compare their calls
and tail jumps leaving the body, arithmetic constants, complete extent,
and first access through RDI. The element starts at offset zero. The
tuple stores it at offset 24. Search disjoint FDEs within 128 KiB for
the corresponding 155-, 171- or 298-byte tuple body. The 297-byte
element variant needs one extra byte for the displacement. Five
pairings are unique. In four groups with two elements and two matching
tuples, preserve the order of the element sections. For 0x34fc380 one
element has two compatible tuples, one on either side. Choose the sole
later section at 0x34a56e0. This ordering assumption is specific to
this artifact. The report keeps both candidates and rejects the earlier
one as a control after comparison. None of these external cleanup
observations earns credit for a drop body or identifies a unique
generic application type.

## Validation

Construct every [linked section](linked-code.bin) before reading
any of the fourteen measured bodies. Populate the compiler's 182
PC32, 112 PLT32 and 504 GOTPCREL fields. Unmasked equality increases
from 55,385 to 58,576 bytes. The earlier tree layout study had used
these as disjoint witnesses with no code credit. No placements from
that study enter this reconstruction.

Verify matching CFI programs and CIEs with relocated personality,
and all 1,848 bytes of the compiler exception tables. All 336 separate
eight-byte binding perturbations fail with 832 changed bytes in total.
All nine alternate cleanup controls fail with 16 changed bytes.
Every one-byte body shift fails. A separate audit placed each source
operand from the report and reproduced every full hash. The FDEs
are absent from the pinned #8298 registry. The captured node and
the linked Rust probe were never run. Whole dependencies, the outer
callers and full node identity remain open.

## Replay

```sh
p=research/work-items/RE-002-node115-l1map-insert-recursing-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115.TestCollectionsMonomorphCensus115.test_negative_controls_rejected tests.test_collections_monomorph_census_115.TestCollectionsMonomorphCensus115.test_harness_forbid_unsafe_and_zero_drop_glue -v
```

Use `--evidence-root` for a separate research/work-items directory
containing the L1Map pair packet and `--objects` for that probe's
build directory. Python 3.14.10 reproduced all three files from the
original replay and an independent recompilation of owner.rs and
probe.rs using the same locked allocator artifacts. Both focused
tests passed.
