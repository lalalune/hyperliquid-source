# RE-002 · Rust vtables, panic calls and formatter data

The [comparison](linked-comparison.json) verifies 19 full FDEs and
6,227 bytes in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Every complete placement is independent of the measured operand.
No finite trials or Wave 20 records are included.

| Census | Dependency | FDEs | Equal before | Equal after |
|---|---|---:|---:|---:|
| std | rust-std | 9 | 2,525 | 2,698 |
| std | rust-core | 5 | 1,452 | 1,704 |
| ThinLTO | rust-std | 5 | 1,631 | 1,825 |

## Evidence

Start with the 33 exclusions in the [previous packet](../RE-002-node115-std-table-link/linked-comparison.json).
Exclude a prior shared-reference witness and retain the original
Rust 1.95.0 rlib and ThinLTO function assignments. Check every source
digest, zero operand, relocation shape and FDE extent. The inputs use
the collections harness at `1be086991fa0c2cfed7c72961074473ba3140f56`.

For each compiler .data.rel.ro record, invert the node's x86-64 RELATIVE
relocations. Intersect the possible record bases from the referenced
method or literal and the field offset. For private methods without
unique names, require the corresponding source shape at a separate
FDE. Check the entire record's non-pointer metadata, alignment and
exact pointer positions. The 19 records contain 43 relative pointers
and occupy 760 bytes. Sixteen have one matching base. Two identical
exception-table shapes have the same two bases. Their ordered,
consecutive compiler sections resolve to 0x64c3a88 and 0x64c3ab8.
The location at ordinal 409 is one of fourteen matching records.
It immediately precedes the independently referenced ordinal 413.
An earlier attempt to use ordinal 372 as an anchor failed the
witness exclusion. The complete packed write-error string instead
determines the ordinal 367 pointer.

Four private helper references use the order of distinct compiler
sections and a match against all same-length disjoint FDEs. Two have
full helper bytes and two have only helper geometry. For panic
handling, the 500-byte archive version of panic_with_hook has no
matching FDE. The 476-byte ThinLTO section identifies one at 0x5c9b316
by its non-relocation bytes. Two GOT references there independently
agree on the HOOK slot. The compiler TLS fields in this disjoint
helper are used for geometry only. No helper, table or string bytes
receive additional code credit.

[Replay](rebuild.py) also checks four jump tables with 37 entries,
13 disjoint functions with 20 named sites, aligned constants and
packed formatter literals. The empty string uses a separate
compiler reference at 0x5c99840. Place all 84 PC32, 17 PLT32 and
74 GOTPCREL fields before comparing [raw output](linked-code.bin)
with no normalization. Perturbing each binding by eight bytes
rejected all 132 controls, with 177 mismatched bytes in aggregate.
An archive audit verified all 19 source and target digests by
recovering zero fields only after the complete comparison.
Thirteen records remain outside this packet, including the held-out
empty string caller, ambiguous aliases and unresolved static data.
This static result leaves whole dependencies and the full ELF open.

## Replay

```sh
p=research/work-items/RE-002-node115-std-vtable-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_negative_control_byte_mutation_breaks_qualification tests.test_thinlto_std_vendor_census_115.ThinLtoStdVendorCensus115Tests.test_own_crate_and_license_gates -v
```

Two independent release/deps trees produced identical files via
`--deps` on Python 3.14.10. Both focused tests passed.
