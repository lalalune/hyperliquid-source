# RE-002 · Wave 20 BTree iterators, VecDeque and small sorts

The [independent comparison](linked-comparison.json) covers 509 complete
.text FDEs and 360,139 of 360,139 bytes of Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [linked compiler bytes](linked-code.bin) have no masks. The
[replay](rebuild.py) keeps the original Wave 20 IDs from
`89c90ff4a905403e50b34e2b739516c263c65c4d` and distinguishes two
sources of independent address predictions.

| Placement | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| Named functions | 142 | 77,600 | 80,993 |
| Two or more disjoint location witnesses | 367 | 269,988 | 279,146 |
| Independent total | 509 | 347,588 | 360,139 |

## Scope and source objects

The original [sysroot mono census](../RE-002-node115-wave20-sysroot-mono-census/)
contains 1,294 records. Its 500 overlapping extents use IDs from the
unattributed A and B or L1Map packets. This replay excludes those
extents and all 38 already raw-equal functions. Another 235 records
are outside the selected families. ID lists for all exclusions remain
in the independent comparison.

The locked Rust 1.95.0 harness supplies compiler objects from 1, 2 or
16 codegen units using the profile recorded for each function. Every
placement requires a complete source section with identical unlinked
bytes, symbol family, relocation positions, kinds, addends and resolved
references. In the independent group 330 use the recorded concrete
symbol and 179 use a different hash for the same generic family.
Compiler aliases must agree. The original application types and the
linker's allocation order remain unknown.

The first 142 FDEs comprise 93 VecDeque wrap copies, 32 shrink guard
destructors, ten insertion sorts and seven small sorts. Their references
use named GLOB_DAT slots, a prior independently attributed Rust panic
helper's unique GOT slot and the named unwind PLT stub. The BTree
functions also require the unwrap_failed helper and jemalloc sdallocx.
The [allocator](../RE-002-node115-alloc-vector-link/rebuild.py) and
[sysroot](../RE-002-node115-sysroot-call-link/rebuild.py) resolvers
recheck these address witnesses separately.

## Duplicate source locations

A compiler panic Location is a 24-byte section containing one absolute
path relocation, a length, a line and a column. The replay enumerates
.data.rel.ro entries with the matching path payload, metadata and
RELATIVE pointer. The two locations used by BTree Iter::next have
12 and 11 copies in the target. Those for IntoIter::dying_next have
16 each. Their path ends in library/alloc/src/collections/btree/navigate.rs.

The placement hypothesis is local reuse of these records by adjacent
specializations of the same generic function. For each source symbol
family the replay considers all older functions from the Rust TLS
runtime, Rust vendor wave 5 and ThinLTO waves 3–5 censuses within
65,536 bytes of its FDE start. The older source digests, full target
FDEs, prior relocation comparisons and PC32 fields are rechecked.
The replay requires two or more distinct older functions to agree on
both location addresses, and each address must match the complete
source Location. The 33 earlier callers used in these predictions
are disjoint from all measured FDEs. They receive no additional credit.
The witness addresses are in the report for independent checking.

This rule gives a single prediction for 161 next and 206 dying_next
functions. Together with the named cohort there are 492 rust-alloc
and 17 rust-core matches. The replay computes 2,525 GOTPCREL, 734 PC32
and seven PLT32 displacements from zeroed compiler operands. Each
displacement equals the binding minus four minus the field VA. No
measured caller contributes its own binding. Both named and witness
placements are fixed before the final complete raw comparison.

## Finite comparisons and controls

Three dying_next and nine next_back FDEs lack the necessary neighboring
witnesses. Enumerating all 912 source-compatible pairs gives one exact
placement per caller, covering 8,893 bytes, up from 8,661. The
[finite report](finite-comparison.json) and [search archive](finite-code.bin)
use caller equality for selection and remain separate. Replacing a
Location with another copy or substituting a different import slot
invalidates every caller, changing 3,007 independent positions and 36
finite positions. Dependency closure and whole-ELF equality remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-mono-link
python3 -B "$packet/rebuild.py" --objects work/target/w20-sysroot-mono/verify
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_wave20_sysroot_mono_115 -v
```

Omit `--objects` to rebuild the three profiles into a temporary tree.
The two complete verifier object trees w20-sysroot-mono/verify and
w20-sysroot-mono-verify replayed identically. The original parent cache
lacked the cg2 objects and failed the compiler member check. GCC 16.2.1
and 13.3.0 compiled the C wrapper probe. No captured program ran. The
Rust instructions retain the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
