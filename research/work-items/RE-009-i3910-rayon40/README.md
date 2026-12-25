# RE-009 #3910 · Four Rayon callees of Storage

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The four existing `foundation` / `vendored-crates` windows retain their IDs,
owners, exclusive ends and complete candidate history. The source and
registry baseline was `49bd592fdcd0d9d4d4c80d981ad292c909b182c2`. The
overlap check also passed at `a75b51a99d25661bbe74bc854e1bbaf11841283f`.

## Findings

All 2,807 bytes of the four independently linked Rust functions match the
captured ELF. The old candidates had 2,603 raw equal bytes. The new
comparison places 50 fields and removes all 209 bytes of comparison
masks, including nine TLS instruction bytes across three sites. The gain
is 204 raw equal bytes. No additional code range is counted.

| Function | Direct Storage caller | Compiler bytes | Old raw equal | Fields | New raw equal |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x29fa060` | `0x231e880` | 793 | 739 | 13 | 793 |
| `0x29fb190` | `0x231ef30` | 793 | 739 | 13 | 793 |
| `0x29fc240` | `0x231eb90` | 978 | 909 | 17 | 978 |
| `0x35c3a40` | `0x3ebe630`, `0x3ebe950`, `0x3ec15a0` | 243 | 216 | 7 | 243 |

[objects.json](objects.json) contains 37 complete post-ThinLTO compiler
sections with relocation tables, CIE, FDE and exception data.
[prediction.log](prediction.log) binds those inputs, the redaction and
placement programs and [prediction.json](prediction.json) before the
comparison. [comparison.json](comparison.json) records all original
differing offsets, old masks, every placement, integer extents and
source offsets into [placed.bin](placed.bin), then the unmasked result.

## What identifies the callees

The predictors only receive compiler sections and an ELF view that
excludes all four text spans including alignment, all four unwind search
rows, all four FDEs and both potential exception-table regions. Visible
adjacent FDEs give the missing search slots and the frame gaps. The
calculation is repeated with two different fills. Guarded reads also
reject both endpoints of every redacted interval with a third fill.
Historical records, old placements and the original target functions are
opened for comparison after the prediction.

The 793-byte compiler bodies have identical unplaced code. Each collector
has one 521-byte caller with two alternative 2,099-byte readers. Both
read a pointer and count for a vector of 0x510-byte items just before
the registry. These loads and the caller's own map load discriminate the
two source layouts. The observed registry, registered-map and caller
offsets are (0x1348, 0x1440, 0x14e0) and (0x7d8, 0x8d0, 0x970). The two
whole independently compiled folder shapes select `0x24e59e0` and
`0x24e63c0` respectively. The common 80-byte list completion and cleanup
each have one whole match, `0x229b990` and `0x2e4bdc0`.

Each join calls the hidden bridge twice and takes the address of a job
that calls it a third time. The cold and cross-registry routines each take
the address of a different job calling that join. This selects one of seven
cold and one of nineteen cross candidates per bridge. Neither text order
nor proximity is a tie breaker.

| Hidden bridge | Join | Right job | Cold root | Cross root |
| --- | --- | --- | --- | --- |
| `0x29fa060` | `0x2959330` | `0x2a13dc0` | `0x295a660` | `0x295db00` |
| `0x29fb190` | `0x2956450` | `0x2a129f0` | `0x295bde0` | `0x295cb40` |
| `0x29fc240` | `0x2952960` | `0x2a13b70` | `0x295bbf0` | `0x295cd30` |

For the 48-byte result two 145-byte LinkedList push routines match.
The drops reached at +133 distinguish 16-byte inner elements (shift by
four) from 152-byte elements (multiply by 0x98). The joins corroborate
both strides. A separate 552-byte holding-folder profile matches one
function, with mode at +0x44 and two flags at +0x148 and +0x149. This
companion models the holding operation using a different crate for User.
Its identifying code and the two 80-byte reader layouts are inferences
about the source types. The code comparisons are observations.

Two disjoint bridge profiles for other row types identify the common
registry, panic operands and worker TLS. The separate accessor at
`0x5bbd780` reads FS base and subtracts 0x488. Each cold and cross job
confirms this worker offset. The cold root's latch occupies a different
cell. For GOTTPOFF the predictor transforms the RIP-relative MOV into a
register-preserving immediate MOV under the x86-64 IE to LE rule. For
PC32, PLT32 and GOTPCREL it writes S + A − P using the predicted address
of the referent, stub or slot. No thread state is read.

All three checkpoint callers multiply by 0x810 and reach the same
2064-byte folder. The cleanup has one 160-byte compiler match.
[records.json](records.json) also passes the unchanged Storage
reference checker for this non-TLS function, with three code and four
symbol references. Its fully placed output matches the independent
prediction. The other three windows use the TLS-aware original
RE-002 controls plus this packet's explicit field checks. The Storage
reference checker treats displacements as PC-relative and is not used to
classify their TLS immediates.

## Unwind and scope

For the three bridges the independent data additions comprise 24 bytes
of search rows, 244 bytes of FDEs and a 37-byte LSDA at `0x24e0bc`.
[unwind.bin](unwind.bin) carries those 305 bytes. The three trailing
LSDA alignment bytes were checked and excluded. [registry.log](registry.log)
covers both inline registries and all named shards. The existing list
records already own the fourth header, FDE and LSDA. In its 100-byte
outside gap the 28-byte compiled table admits 19 aligned starts. Only
`0x2b7724` agrees after reveal. The FDE pointer at +17 is conditional and
no list metadata is proposed. All eight call-site rows compare exactly.

[controls.json](controls.json) retains 100 exterior perturbations, seven
compiler role swaps, the exchanged folds, 246 wrong field choices, every
single-bit code flip and a low-bit flip at each compared metadata byte.
The old same-size list candidate still differs at 18 fixed offsets.
[previous.json](previous.json) preserves it inside the prior 243-byte row.
[policy.log](policy.log) covers the eleven proposed spans, dynamic-slot
exclusion and 65 identity, digest, overlap and prior controls.

The work uses several independent Rust profiles derived from the existing
RE-002 models. Their descriptive types and placeholder user operations
do not establish the original Cargo graph, the behavior of all downstream
functions or any wider Storage milestone. No captured program or harness
was executed. No runtime behavior or gate change is claimed.

## Reproduction

From the repository root with Python 3, pyelftools and Capstone, run

```sh
p=research/work-items/RE-009-i3910-rayon40
bash "$p/replay.sh"
python3 -B "$p/proposal.py" code
python3 -B "$p/proposal.py" data
```

Omitting the selector prints both sets of proposals. No registry is
written. Add `--rebuild` to the shell command on Linux x86-64 with Rust
1.95.0 and the locked crates cached. [build.sh](build.sh) invokes Cargo
offline with one job and intercepts link inputs after ThinLTO. It selects
the prefixed allocator declarations from tikv-jemalloc-sys without
building a native allocator. The harness inputs and Rust dependency
pins are in [BUILD.sha256](BUILD.sha256). The other inputs are in
[INPUTS.sha256](INPUTS.sha256).

[variants.log](variants.log) preserves an exploratory shared-target
profile (`all`) with a 551-byte fold and unprefixed allocator names.
A separate output directory and save-temps profile (`test`) recovered
552 bytes. Only the prefixed profiles (`final`, `repeat`, `moved`)
satisfy the allocator checks. [build.log](build.log) and
[rebuild.log](rebuild.log) are independent Linux runs on Boat 09.
The repeat retained all list link objects for [references.py](references.py).
The third build used a different checkout path. Rust crate disambiguators,
legacy hashes and private constant labels changed in 125 occurrences.
[check_build.py](check_build.py) checks consistent label identities,
backreference positions, every compiler byte, kind, offset and addend
and every predicted address. [relocated-check.log](relocated-check.log)
records the identical results after label comparison. The static ELF
comparison and ownership replay ran separately in the source checkout
and are recorded in [offline.log](offline.log).
