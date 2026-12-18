# RE-002 #3929 · Two-element tuple diagnostics in .data.rel.ro

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04, ELF integration, foundation dependency. Baseline d4e978a370.
Addresses are VAs and ends are exclusive.

## Question and comparison

Can the compiler's two-element TupleVisitor explain the historical
[uncompared data objects](../RE-002-node115-data-objects/objects.tsv.xz)
for "a tuple of size 2", and which consumers actually reference them?
The [earlier placement search](../RE-002-node115-serde-expected-tables-link/)
used candidate tables without reconstructing those bytes.

The [MessagePack probe](../RE-002-i3929-elf-map-visitors/probe.rs)
retains a TupleVisitor through any_inner, CGU 00 section 34, PC32 at
+1915. Its compiler table in section 246 has no drop, zero size and
alignment one. Its only R_X86_64_64 at +24 has zero addend and resolves
to Expected::fmt in CGU 06 section 439. The method loads the text
through a single PC32 field at +14. Each 25-byte target FDE matches
21 raw bytes and all 21 bytes outside the field, including the length
immediate. All five unwind comparisons agree.

| Formatter | Text | Distinct tables |
| --- | --- | ---: |
| 0x1529bc0 | 0x4661b7 | 2 |
| 0x1529c20 | 0x4661b7 | 2 |
| 0x26a13d0 | 0x5f3f54 | 119 |
| 0x38db600 | 0x7a0390 | 228 |
| 0x5941c90 | 0x937c9d | 48 |

The [raw log](offline.log) lists each address and all bytes. Across
399 distinct tables, 12,768 file bytes agree with the relocatable
object including 3,192 bytes of zero slots. Each slot has one
R_X86_64_RELATIVE to a matching formatter. Data outside slots totals
9,576 bytes. The ELF provides the actual assignment among equivalent
methods. This tests referent identity, leaving placement and concrete
tuple types unknown. Corruption checks reject a changed alignment,
truncation, missing slot, shifted addend, shifted text, the map
formatter at 0x2772ff0, and changed or shortened machine code.

## Consumers

Every table has an incoming RIP-relative LEA decoded forward from
a caller FDE start. Across 644 FDEs, 1,144 uses lead directly to a
call and 248 cross one unconditional jump within the same FDE. The
checker follows instruction boundaries and verifies RDX or RCX stays
live, or observes RAX saved at RSP+16 during message construction.
The use rows include caller bounds, FDE, LEA address, displacement
offset, register, callee and traversed instruction offsets.

Each of the 22 call targets matches a complete compiled section outside
its recorded relocation fields. Seventeen use the pinned unplaced
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/) sections
for invalid_length (930 references), peek_invalid_type (272) and
ContentDeserializer::invalid_type (15). The MessagePack build supplies
three Error::custom copies (173), and the unmodified 16-unit
[artifact build](../RE-002-i3929-elf-value-map/) supplies two Value
invalid_type bodies (2). For example, 0x63f8528 is used by 0x14b3770
at +2787 and +2827 with RCX and the 0x14a1910 length helper.
0x6420ad8 at 0x1dbf800 +1142 and +1188 reaches both 0x2cf1300 and
0x1d76fd0. Offsets name the four-byte operands.

The compiler table and the callee checks support Serde attribution.
A direct probe search gave no full caller matches for this family.
These are static paths. Branch reachability, the callers' other bytes,
the full formatting argument flow, callee-internal edges, and
whole-ELF identity remain open. No new code range, gate or data
registry entry. The denominator is restricted to 32-byte vtables with
zero prior comparison, this header, a 25-byte formatter shape and the
specified text. Other shapes may use the same text.

## Replay

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7 and NumPy.
Both offline locked release builds use ThinLTO. Only saved objects
are read. Run from the repository root with fresh work names.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-tuple-tables
for n in a b; do
    bash "$p/../RE-002-i3929-elf-map-visitors/build.sh" "tuple-r-$n"
    bash "$p/../RE-002-i3929-elf-value-map/build.sh" "tuple-v-$n"
    python3 -B "$p/check.py" "work/tuple-r-$n" "work/tuple-v-$n" >"work/tuple-$n.log"
    cmp "$p/offline.log" "work/tuple-$n.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
