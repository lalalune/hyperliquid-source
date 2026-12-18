# RE-012 #3921 · Who consumes the owned header at 0x2ef4190?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 46381636e5. All addresses are ELF VAs with exclusive ends.
Static inspection and offline compilation only.

## Ownership evidence

The [ASCII copy packet](../RE-001-i3929-w14n42-ascii-copy/) left
the assets and Info API proximity labels unresolved. Its no-overlap
precondition applies to the old registry. The [response packet](../RE-012-info-raw-content-type-115/)
matched the helper but deferred attribution. This comparison assigns
the lookup to the Info API raw reply path on the following evidence.

* At 0x2b925a1 tag 3 selects the 136-byte copy. The call at 0x2b925e1
  uses slot 0x64e77e0 with relative destination 0x2ed92e0.
* A scan over .text finds a single E8/E9 or RIP-relative LEA candidate
  for the exact helper entry, including unaligned candidates. It is
  the decoded call at 0x2ed9302. The converter supplies the 12 bytes
  `content-type` at 0x641e34. No R_X86_64_RELATIVE in .rela.dyn
  points at the entry. This does not rule out computed references.
* With the [MIT Axum probe](../RE-012-info-raw-tuple-115/rows.rs),
  the complete raw converter section agrees with the prior converter.
  Its field at +35 resolves to the local Rust header function. That
  function calls the http 0.2.12 HdrName specialization. The receiving
  code tests the absent-string niche at 0x2ed930e and takes the
  application/json fallback on absence.

This is an allocation by function in the reply chain. The original
crate and module name remain unknown. The generic HTTP operations
below the helper retain their own dependency registrations.

## Observations and controls

A missing key or a rejected byte returns the absent sentinel. An index
equal to the bucket count takes the bounds panic at 0x2ef424c.
The unsigned test at 0x2ef41f8 accepts bytes 32 through 126 and the
separate test accepts tab. This excludes 31 and 127. Zero length
produces a present empty string. Nonempty accepted bytes are copied
unchanged, including leading or trailing spaces. Adding str::trim
gives 264 bytes and fails the 255-byte boundary.

Both 24-byte panic Locations agree, including the filename length.
The build uses rustc path remapping for the locked http crate, deriving
the prefix from the authenticated target. The filename match therefore
checks the remapping, not the original build environment. Both relocated
filename pointers select the same 67 bytes at 0x43c9be. Location
0x6460fb8 has line 764 column 42 and 0x64615b0 has line 1471 column 61.
The two 256-byte tables at 0x642edf and 0x641e40 and both 16-byte
constants are checked against the compiler sections.

## Comparison

| Extent | Equal raw | Relocations | Equal placed | New credit |
|---|---:|---:|---:|---|
| 0x2ef4190..0x2ef428f | 228/255 | 7 | 255/255 | Info API |
| 0x2f04a70..0x2f04df7 | 875/903 | 7 | 903/903 | none |
| 0x2edd070..0x2edd42d | 925/957 | 8 | 957/957 | none |
| 0x2ed9100..0x2ed92d7 | 471/471 | 0 | 471/471 | none |

[census.json](census.json) retains unlinked sections, fields and linked
frame records. [bodies.bin](bodies.bin) contains only the unlinked lookup.
Searching 144 single-start 255-byte FDEs with only four bytes per PC32,
GOTPCREL or PLT32 field excluded gave one match. Placement uses the
destination or slot minus four minus the field VA. All bytes then agree.
All 227 nonfield bit flips and all seven destination shifts by one fail.
All four full CIE/FDE comparisons pass after resolving the FDE back
pointer and PC32 start. None has an LSDA.

## Reproduce

Run from the repository root with the locked crates cached, rustc 1.95.0,
Capstone and pyelftools. [offline.log](offline.log) records versions and
outputs. The rlib uses two codegen units and the ThinLTO staticlib five,
with checked overflow and opt-level 3.

```sh
set -eu
p=research/work-items/RE-012-info-header-lookup-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i79/A work/i79/B; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i79/A/rows.sha256 work/i79/B/rows.sha256
```

## Remaining gaps

The parser behind 0x64e2548, allocator, panic routines and imported
bcmp and memcpy are checked as destinations only. There is no dynamic
method call in the lookup. The tuple conversion at 0x2ef3930 still
needs a complete copy-order match and linked Bytes dispatch tables.
No component denominator or gate change is claimed.
