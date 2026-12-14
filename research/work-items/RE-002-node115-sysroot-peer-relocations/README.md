# RE-002 · Rust sysroot references from separate functions

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base registry at `a33014b355f5db34786f6a688399d6d453874853`.

How often do independent copies of a compiler section predict all of its
references? Across 1,889 complete .text FDEs, 880 now match every byte
(437,858 bytes). Of the other 1,009, 990 improve and 19 stay unchanged.
The [raw comparison](comparison.json) gains 54,516 equal positions over
the [unlinked Rust 1.95.0 inputs](../RE-002-node115-sysroot-residual-census/).
These existing dependency windows add no new address coverage.

| Library | Compared FDEs | Fully equal | Bytes in fully equal bodies | Additional equal positions |
| --- | ---: | ---: | ---: | ---: |
| core | 1,268 | 616 | 132,286 | 24,140 |
| alloc | 559 | 249 | 304,226 | 29,730 |
| std | 62 | 15 | 1,346 | 646 |
| Total | 1,889 | 880 | 437,858 | 54,516 |

## Disjoint reference functions

1. The [replay](rebuild.py) takes the 3,221 FDEs from the original census.
   It checks SHA-256, compiler section bytes, census links, target digest,
   file-backed executable bytes and unwind bounds. It reuses the archived
   compiler output. The 172 harnesses were not recompiled here. The six
   functions with thread-local storage relocations are left out. The
   148 windows already assigned to other builds remain untouched.
2. Group the remaining functions by exact compiler bytes and ordered
   relocation offsets, kinds and addends. There are 1,105 templates.
   Reserve all other-build entries as outside evidence. Divide addresses
   at 0x2e00000 and 0x4700000, a layout hypothesis from the three repeated
   Rust code regions. In each region containing at least two eligible
   members of a template and no reserved one, hold out the lowest address.
   If the whole template still lacks a witness, reserve its first member.
   The 1,326 outside functions and 1,889 scored functions are disjoint.
   The closest reserved member of the same template in the same region
   wins, then the nearest outside it, with ties going to the lower address.
3. Read the signed dword operands **only in reserved bodies**. Their
   bytes with those fields cleared must equal the compiler section.
   Compute each destination as displacement + field address − addend.
   For corresponding fields of two reserved functions in different
   regions, collect destination pairs keyed by region pair, ELF kind
   and first destination. Of 789 keys, 698 have one distinct answer.
   Use only those translations. Otherwise retain the reference address
   or substitute the caller's own start for a direct self reference.
   There are 788 distinct direct peers. No translation uses a scored
   function as evidence.
4. Freeze the proposals before comparing caller bytes. Place one
   signed dword per compiler relocation using destination + addend
   − field address. No other byte can change. A failed field reverts
   to the compiler's four zero bytes. The comparison retains every
   [unsuccessful complete trial](rejected.bin), its differences, and
   the [final placement](placed.bin). There is no second attempt.

For example, the BTreeMap drop at 0x2473280 has the same compiler
template as 0x38ed690. The two calls at offsets 105 and 178 use the
translation from 0x3909890 to 0x24444f0. At offset 1051 the PC32
reference maps from 0x646ebc0 to 0x642fba8. The body rises from 1,041
to 1,065 equal positions. The comparison records every supporting
pair and offset, including alternative destinations on ambiguous keys.

## Results and limits

Reusing peer destinations alone predicts 746 entire bodies (262,355
bytes). With the regional mappings, 823 of 845 changed PC32 and 63 of
69 changed PLT32 proposals are correct. No GOTPCREL translation changes
a proposal. These cuts were selected after exploratory comparisons on
the same artifact. The [offline log](offline.log) includes alternatives,
including finer intervals that reduced the number of complete matches.
This measures a within-image reconstruction and supplies no estimate of
performance on another binary.

| Reference | Proposed | Exact operands | Unresolved |
| --- | ---: | ---: | ---: |
| PC32 | 2,932 | 2,479 | 453 |
| PLT32 | 3,707 | 2,131 | 1,576 |
| GOTPCREL | 9,905 | 9,398 | 507 |

Raw equality rises from 1,281,327 to 1,335,843 out of 1,345,310 bytes.
The full trial count of 1,338,649 includes incidental matching bytes in
rejected fields and is excluded from credit. All 9,467 final differences
are inside the 2,536 remaining four-byte fields. Only those fields are
masked in the separate relocation comparison. Shifting each accepted
destination by eight breaks all 14,008 operands. Equal instructions do
not uniquely determine generic types, original symbol names, the full
link graph, other helpers, pointed-to data or unwind byte equality.
The Foundation identity gate remains open.

## Replay

The [prior registry rows](previous.json) preserve every replaced input,
including the source hashes and original relocation pointers. The old
census test required each active row to point directly to its unlinked
mask, failing on a newly exact row. It now checks that requirement on
the archived entry, pins the same IDs and extents, and independently
reconstructs the new witness pairs, operands and raw outputs. The test
also checks failed trials and restores the same masks for partials.
The concurrent #8795 merge changed 28 disjoint entries, which passed
a separate 19,661-byte comparison.

Run at the repository root with Python 3.14.10 and the authenticated
artifact. The [original census](../RE-002-node115-sysroot-residual-census/README.md)
describes compiler versions, source terms, harnesses and assumptions.
No captured binary is executed.

```bash
p=research/work-items/RE-002-node115-sysroot-peer-relocations
mkdir -p work/3906-residual-review
git show a33014b355f5db34786f6a688399d6d453874853:research/byte-windows.json > work/3906-residual-review/base.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --registry work/3906-residual-review/base.json
python3 -B -m pytest -q --tb=short tests/test_sysroot_residual_census_115.py
make verify catalogue-check
```
