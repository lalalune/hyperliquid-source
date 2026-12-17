# RE-002 · Rust sysroot dispatch and conversion tables

The [comparison report](linked-comparison.json) covers 37 complete
FDEs and 31,556 exact bytes in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All 37 use independent placements. No measured bytes are used for
candidate selection. There are no finite or Wave 20 records.

| Source census | Dependency | FDEs | Equal before | Equal after |
|---|---|---:|---:|---:|
| std | rust-std | 21 | 13,497 | 13,746 |
| std | rust-core | 8 | 5,332 | 5,425 |
| ThinLTO | rust-std | 8 | 12,034 | 12,385 |

## Inputs and method

Use rustc 1.95.0 with the rlibs and release ThinLTO collections
harness at `1be086991fa0c2cfed7c72961074473ba3140f56`.
Check the [earlier sysroot report](../RE-002-node115-sysroot-shared-bindings-link/linked-comparison.json)
and [ThinLTO report](../RE-002-node115-thin-sysroot-neighbor-link/linked-comparison.json).
The remainder outside the demangler contains 70 FDEs after excluding
prior measurements and their shared-reference witnesses. This leaves
33 outside the present comparison, including unresolved static data,
vtables and private helper calls.

[Replay](rebuild.py) checks the published source hashes, compiler
relocations and FDE boundaries. It prepares every result before
comparing the first measured caller. For each LLVM switch section,
the code solves all PC32 entries against their original compiler
addends and the owning function address. Require every branch to
stay inside that FDE and every complete table section to have one
solution within .rodata. This resolves 684 entries across 27
tables in 18 sections. The data bytes have no separate coverage.

Four independent sites in 0x1687dc0, 0x1688d50 and 0x5ca9340
reference merged 16-byte constants. Their verified payloads bound
a region from 0x450b60 through 0x455ff0. Require each aligned
candidate in this region to be unique. Other literals use adjacent
compiler sections, seven disjoint callers with 17 reference sites,
the unique full Unicode case conversion tables, and the unique
GOT slots for POWER_OF_FIVE_128 and WHITESPACE_MAP. The large-table
check applies only to dedicated sections. A first version wrongly
tested a whole pooled string section and failed its uniqueness test.

Nine other callee addresses come from separate FDEs. Compare their
non-relocation geometry and, when the bindings resolve, require all
bytes to match. This reduces 124 repeated six-byte bodies to the
single observed Debug adapter. Two identical 179-byte bodies without
relocations have matches at 0x5c790f0 and 0x5c792c0. Assign them by
their distinct compiler section order. Eight helpers have full raw
support. The 741-byte Searcher helper at 0x5ca9530 has one matching
FDE after clearing the source-defined fields, with a location operand
still unresolved. These helpers are placement witnesses only.

## Checks

Patch the compiler's 95 PC32, 34 PLT32 and 71 GOTPCREL fields. Compare
the [complete bytes](linked-code.bin) with no masks. Separate eight-byte
address perturbations rejected all 153 incorrect bindings, with
204 changed bytes in aggregate. An independent archive audit verified
all 37 original IDs, lengths and target hashes and recovered all source
hashes by clearing just the reported fields. This is a static subset
of the node. No full dependency, helper, ELF or runtime equivalence
is claimed.

```sh
p=research/work-items/RE-002-node115-std-table-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_negative_control_byte_mutation_breaks_qualification tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_own_crate_and_license_gates -v
```

Two separate collections builds produced identical code and JSON with
Python 3.14.10. Both focused tests passed. For an existing build, pass
its release/deps path using `--deps`.
