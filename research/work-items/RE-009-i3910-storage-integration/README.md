# RE-009 / #3910. Storage comparison on node #115

Target Linux x86-64
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This comparison joins the Storage [function inventory](../RE-009-i3910-storage-function-inventory/README.md),
the [reconciliation of historical owners](../RE-009-node115-storage-4of4-dec24-scope-reconciliation/README.md),
and the [compiler relocation review](../RE-009-i3910-relocation-review/README.md).
It covers the first-party corpus and separately describes registered
Storage dependencies. No captured executable ran.

## Reproduce

Run at the repository root with Capstone 5.0.7 installed.

```sh
p=research/work-items/RE-009-i3910-storage-integration
python3 -B "$p/review.py"
python3 -B "$p/edges.py"
python3 -B "$p/bindings.py"
python3 -B tools/run_tests.py --only tests/test_storage_component_identity_3910_115.py
```

[review.py](review.py) checks the immutable 97-profile input in
[baseline](baseline/) and the larger 126-profile revision introduced by
`96d33eee31`. The initial comparison includes one consensus caller.
[review.json](review.json) keeps the two comparisons separate, including
any field regressions. The earlier classifier and original rows are
preserved. The location of those original inputs is pinned here because
the upstream review grew after these experiments. The active classifier
still comes from [storage-reference-check](../RE-009-i3910-storage-reference-check/README.md).

[profiles.tsv](profiles.tsv) selects one full link profile per caller.
A later experiment replaces an earlier row in its entirety. Each profile
has its own compiler controls and assumptions. Combining the observations
does not establish one executable that emits every profile simultaneously.
[remaining.tsv](remaining.tsv) preserves writable cells and any differing
references, including source positions, even for callers with all code
bytes matched after placement. Referent equality in this classifier is
one level deep. It cannot imply a recursive match of each helper.

[edges.py](edges.py) rereads the ELF, materializes registered source
slices and decodes every instruction in the reviewed extents.
[graph.json](graph.json) separates first-party and dependency totals.
[edges.tsv](edges.tsv) records the instruction, field and dynamic binding
for each outward operand. [recursive.tsv](recursive.tsv) retains
self-calls. [indirect.tsv](indirect.tsv) gives a separate census of
computed control transfers. The [first-party](../RE-009-i3910-indirect-fp/README.md)
and [dependency](../RE-009-i3910-indirect-dep/README.md) packets review
those sites. [functions.tsv](functions.tsv), [data.tsv](data.tsv) and
[slots.tsv](slots.tsv) separate target extents, object slices and loader
relocations. A normalized external target keeps its actual masked byte
count. An observed call target alone cannot establish the target's code.

The [unwind review](../RE-009-i3910-unwind-review/README.md) and
[tail replay](../RE-009-i3910-unwind-tail/README.md) account for 1,601
records across 599 extents. The placement assumptions and independent
outside witnesses are in the two packets. [overlaps.json](overlaps.json)
retains the independently reproduced proposals already included in the
upstream data sweep at `d006327f3146cf142722e74f41c89d6e11af4d9e`.
Those bytes are counted once under the retained IDs. The grouped records
are resolved at the offset within the retained row.

The [native archive](../RE-009-i3910-native-archive/README.md) and
[native checkpoint](../RE-009-i3910-native-receipt/README.md) packets
separate offline database behavior from compiler comparisons. The
recorded tests and static comparisons alone make no whole-node claim.

## Direct references and writable data

[bindings.py](bindings.py) matches the ELF instruction stream to the original
compiler field equations and to the [whole-caller profiles](profiles.tsv).
The 142 registered first-party functions contain 25,562 instructions
in 114,795 bytes. All placed bytes match without masks. There are
3,225 outward operands and six self calls. Of these 3,231 references
the compiler comparison accepts 3,072, treats 154 as writable and
records five source-position differences.

The [eight-byte tracker](entry8.json) adds a separate 1,625-byte
compiler profile with 38 matching fields and three cache references.
Commit `9b47f3206e` attributes the live `Entry::or_insert_with` extent
to rust-alloc. The checker reads the two independently built sources
and requires the same complete body and one live registration. Both
indirect calls move with the tracker to the dependency census.

Of the combined 3,272 fields, 3,268 have compiler relocations. Four
self calls were resolved by the assembler. In 23 cases a
[different symbol base](rebased.tsv) and addend give the same address.

The combined compiler comparison accepts 3,110 references. The [outstanding
observations](remaining.tsv) include five source positions plus 157 accesses
to mutable state. This count excludes the [consensus formatter](../RE-009-i3910-ip-ownership/)
retained in the older input for comparison. See the [review](review.json)
and [joined evidence](bindings.json) for the two populations. The direct
checks allow one layer of comparison of called functions. Equality of
their descendants is a separate question.

The [scanner](../RE-009-i3910-spec35/README.md) at `0x2698000` now
reaches the 514-byte projection and matches all 41 references. In the
[joint link](../RE-009-i3910-body-link/README.md) the projection keeps
12/12, the pair 24/24 and the 446-byte block destructor 11/13.
The [transaction comparison](../RE-009-i3910-envelope-link/) resolves
both deeper calls to the 330-byte envelope destructor in one reader
while retaining the scanner, projection and pair. All 137 references
across nine functions agree. Its link has 3,806/4,312 raw compiler
bytes equal and 3,764/3,764 outside the four-byte fields. Disjoint
callers select the five deeper bodies with all nine ranges hidden.
The two marker callers
account for the [five remaining positions](../RE-009-i3910-position35/README.md).
Disjoint references bracket those five addresses. Eight controlled build
changes isolate the source coordinates. The original coordinates are
still inputs to their placement, so the five stay in this difference set.
The [group comparison](../RE-009-i3910-group-check/README.md) checks
the supplied positions and regressions when all 29 profiles are taken
together. The [cleanup comparison](../RE-009-i3910-pair-cleanup/README.md)
finds a matching subgraph at the cost of three caller matches.
The separate [hub](../RE-009-i3910-hub-followup/README.md),
[decoder](../RE-009-i3910-decode-full/README.md) and
[constructor](../RE-009-i3910-construct-followup/README.md) profiles
preserve their whole-caller comparisons.

All 157 [mutable accesses](cells.tsv) resolve to four complete file
images. The table counts references, so multiple loads of the same cell
give no additional byte credit. Each initializer has a checked RELATIVE
slot and an equal body on this build. The comparison ends before any
initialization runs.

| Address | Size | Uses | Initializer | Equal bytes |
| --- | ---: | ---: | --- | ---: |
| 0x64f0190 | 32 | 4 | [0x15689d0](../RE-009-i3910-program-proof/) | 331 |
| 0x64f01c0 | 32 | 140 | 0x1568de0 | 2,364 |
| 0x64f06c0 | 88 | 11 | 0x17785f0 | 383 |
| 0x64fdfc0 | 16 | 2 | None | — |

The [argument-cache trace](../RE-009-i3910-arguments-force/README.md)
checks 45 force calls plus seven calls through the same Once slot that
belong to another static. The [configuration trace](../RE-009-i3910-config-force/README.md)
separates directory reads from the writer selector. Neither substitutes
an observed runtime value for an initial image.

The [default bytecode path](../RE-009-i3910-default34/README.md)
loads the existing Arc or reaches adapter `0x435059c`, the method at
`0x6487598+32` and initializer `0x4350040`. The 40-byte table is a
Foundation dependency. The unplaced callback agrees at 487/547 bytes
and 483/483 outside its compiler fields. The [exterior reference
comparison](../RE-009-i3910-default42/) places all 16 fields. It also
places the shim, nested initializer and Arc cleanup. Their combined
comparison advances from 731/813 to 813/813. The actual
process-wide initialization and allocation error hook remain open.

Two [other initializers](../RE-009-i3910-defaultpeer42/) at
`0x5b07eb0` and `0x5be6db0` can win the force of `0x64fdfc0` before
the persisted decoder. Both 535-byte bodies now match without masks.
The two placements close 31 operands and add 97 matching bytes.
The reference count above concerns only the original Storage inputs.

## Scope and external destinations

The dependency set covers 457 functions, 38,396 instructions and
150,685 placed bytes. All match without masks after the [two remaining
copies](../RE-009-i3910-twin35/) were checked. The [destination table](functions.tsv)
covers 462 distinct call or text-address destinations of the first-party
functions. All 462 destination bodies now agree byte for byte. Among 498
destinations of the dependencies, 495 agree and three retain nine
four-byte fields. The sets overlap. A destination with equal text can
still refer to another function whose internal operands are unresolved. Four first-party and five dependency data references
are represented by pointer tables checked slot by slot. Only those slots
are claimed for such tables.

Every [indirect transfer](sites.tsv) is joined to its instruction.
Among the sites with identified function addresses, all 21 distinct
first-party call destinations and all 15 dependency call destinations
now have equal bodies. These sets can overlap. The [five error
methods](../RE-009-i3910-errslots42/) account for the last five
first-party destinations, with 626/626 bytes placed. Two separate
validation peers retained differences. The [range task](../RE-009-i3910-taskslot42/)
accounts for the last dependency destination and three related methods,
with 1,794/1,794 placed bytes. The first compiler profile missed two
exception bytes at `set_stage`. The matching 16-unit profile was selected
after that comparison using the separate Cell frame and frame extents.
First-party code has 181 sites, including 15 tables with 594 entries,
13 bounded and seven path-excluded transfers. There are 20 open sites.
The [EVM reader](../RE-009-i3910-evm-receivers/README.md) establishes
two fixed cleanups and one two-target cleanup. Its six encoder sites
remain open. These six, the four [archive sites](../RE-009-i3910-archive-receivers/README.md),
the eight [formatters](../RE-009-i3910-formatter-paths/README.md) and the
two [join payloads](../RE-009-i3910-join-payload/README.md) each have
path-specific controls. The wider entry contracts remain open. In
particular an ordinary map decode excludes one archive replacement and
the JSON admission path admits spare capacity. Neither conclusion
licenses a global three-table bound.
Dependencies have 362 sites, including 29 tables with 728 entries and
151 open sites. A call through a runtime-selected value retains its open
target set. The joins reject mutated switch destinations, displaced
relocations, incorrect loader targets and substitutions of open sites.

The [contract producers](../RE-009-i3910-contract36/) constrain the six
encoder calls on the system-installation path. Incoming account code can
have other backing storage. The [formatting cases](../RE-009-i3910-fmt35/)
give 20 single-writer, six conditional and 17 excluded transfers on
specified paths. The [error and Rayon cases](../RE-009-i3910-traits35/)
check eight cleanup sites and two dispatch sites. The [checkpoint
launch](../RE-009-i3910-rayon41/) has 59 slots. On success starting
from the fresh output shown there, each slot invokes its constructor
and visitor. The full run therefore needs all 44 visitor and 36
constructor addresses. The four additional Foundation dependency
functions compare 3,175/3,181 bytes before masking. Two join cleanup
calls remain conditional. Eight unwind records contribute 390 bytes.
All of these results depend
on their entry paths, so they leave the global open-site counts unchanged.

The [dependency Bytes census](../RE-009-i3910-bytes35/) traces 92
indirect releases in 44 functions. Preserving an admitted block's empty
ommer collection excludes 40 instructions. Twenty of those also require
an earlier ommer release to unwind. These exclusions overlap. The
receivers in arbitrary dependency callers remain dynamic.

### Checkpoint visitors

The [per-function check](checkpoint.tsv) starts with each of the 59
launcher slots, follows the terminal jump targets and then includes
both methods in the 203 nested rows. It counts a shared address once,
giving priority to the outer set. The 252 full extents consist of 250
ABCI rows and two Storage rows. The
[test](../../../tests/test_storage_component_identity_3910_115.py)
rebuilds each address set and compares the active source, FDE, permitted
mask positions and digest to the pinned ELF. New placements can shrink
each remaining set without weakening the recorded lower bound.

| Distinct functions | Bytes | Former raw matches | New raw matches | Whole functions | Open fields |
|---|---:|---:|---:|---:|---:|
| Outer and jump destinations | 25,409 | 24,174 | 25,353 | 77 of 84 | 14 |
| Additional nested methods | 59,225 | 56,986 | 59,009 | 131 of 168 | 54 |
| Total | 84,634 | 81,160 | 84,362 | 208 of 252 | 68 |

The former set had 87 complete bodies and 889 fields still masked.
[Constructors](../RE-009-i3910-raycreate42/) and
[jump thunks](../RE-009-i3910-rayleaf42/) now match in all 35 cases.
[Fixed records](../RE-009-i3910-rayvisit42/) retain 26 words across
ten visitors. [Collection visitors](../RE-009-i3910-raywave42/) retain
41 across 33. The [serializer study](../RE-009-i3910-raylink42/)
matches all 22 of its functions. [BolePool field evidence](../RE-009-i3910-fieldtypes43/)
and two independent builds of the
[remaining visitors](../RE-009-i3910-raytail42/) leave one empty marker
in the walk at `0x2600b50+36`. The neighboring visitor at
`0x2600ae0+36` retains another outside the walk. Both possible tables
have identical methods. [Two controlled Rust builds](../RE-009-i3910-emptyorder43/)
reverse the +36 symbol indices while preserving every other object byte.
Their two shared libraries differ only in the two linked operands.
The trial losses, duplicate-table assumptions and alternatives are
preserved in the individual comparisons.

The subsequent placements remove 67 more fields in 43 functions.
[Field layout](../RE-009-i3910-visitfield43/) and
[unit types](../RE-009-i3910-visitunit44/) resolve the 26 fixed-record
operands. The [collection key study](../RE-009-i3910-wavetype43/)
places 25 operands. The [value study](../RE-009-i3910-wavepeer43/)
places 14 on its first attempt and two under revised assumptions
after comparison. [Five shared functions](../RE-009-i3910-wavejoin44/)
require both plans against the same predecessor. They contribute 40
additional equal bytes in total, counted once in the table below.

| Current comparison | Complete functions | Raw equal bytes | Open fields |
|---|---:|---:|---:|
| Outer and jump destinations | 84 of 84 | 25,409 of 25,409 | 0 |
| Additional nested methods | 167 of 168 | 59,221 of 59,225 | 1 |
| Total | 251 of 252 | 84,630 of 84,634 | 1 |

The remaining field is the marker at `0x2600b50+36`. The test
authenticates the earlier table separately and compares the active
sources with every complete target extent. This does not establish
one link or prove original Rust type names.

These counts exclude the [22 group helpers](../RE-009-i3910-raygroup43/)
and the [eight Locus worker functions](../RE-009-i3910-locusjob43/)
which now compare 19,010 and 3,272 code bytes respectively without
masks. [Eight exception-table pointers](../RE-009-i3910-grouplsda44/)
now agree under the observed monotone ordering of the tables. Eleven
disjoint cleanup records occupy the 220 intervening bytes. Relaxing the
order assumption permits 20 assignments. The 1,312 data bytes involved
already have ABCI owners. The [join controls](../RE-009-i3910-joinpeer43/)
explain why two predicted cleanup calls stay masked. A shared cleanup
and an unused retained copy can have the same observed frame shape.

[The second overlap ledger](wave32.json) covers 60 records retained from
upstream at `86493149fb170fc178b3f1a73e99608c458b777a`. Both compiler
sources and the ELF agree on 2,228 semantic bytes. Six independent LSDA
records include three additional zero alignment bytes each. These 18 bytes
are checked separately and excluded from the common extent. The two
ledgers together add zero duplicate coverage.

[The third ledger](wave33.json) preserves 21 independent records sharing
988 bytes with 18 registrations at `994184598469a56a96b80e896f9828b17449ee20`.
Two pairs of eight-byte headers and one pair of 88-byte frames fill three
combined extents. The checker rejects partial coverage, overlapping slices
and owner changes, including the six-byte first-party literal at 0x7cb39e.

[The fourth ledger](wave34.json) authenticates 142 bytes shared
with five registrations at `5ca6a3f53f`. Three are unwind records and
two are string data. The live registrations remain the only credit.

[The fifth ledger](wave38.json) checks 48 records and 1,589 bytes also
registered at `5f17350395a0c98bf5b4a3a93e103bfa6810b5e4`. The original
review required identical owner labels and could not check 13 changes
of attribution. The [binding check](bindings.py) retains both labels,
checks each placement against the ELF, and compares the 17 loader
slots separately. All 48 upstream registrations retain their owners.
This adds no duplicate bytes.

[The sixth ledger](wave45.json) compares 23 placements against 22
objects at `55e164327feb0aa3158c44f231f9971a79efa99a`. All 973 bytes
match both the retained sources and the #115 file. The former complete
object check rejected four larger registrations. Two include three LSDA
alignment bytes each. The header at `0xbe2c5c` includes the preceding
eight-byte index entry and the FDE group at `0xd78218` also covers the
80 bytes at `0xd78268`. The binding check now verifies those exact
boundaries and excludes all 94 additional bytes from corroboration.
Four controls move those boundaries or omit a matched byte.

[The seventh ledger](wave46.json) checks 68 overlapping unwind objects
against the ELF layout at `92d195d997e0719b45816af9b8021d23ece8d392`.
The original sources match all 2,850 common bytes. Seven tables contain
18 further bytes of alignment. Only the ELF layout owns those bytes.
Three dependency labels changed. Both attributions remain checked.

[The eighth ledger](wave48.json) checks 11 further unwind records and
the nine-byte constant at `0x93ebae` on `1c98a3ef25be105a9f2fa2c7e34f4c409391fc4f`.
Both sources reproduce all 338 shared bytes. The exception table at
`0x18d2c0` has three additional zero bytes of alignment. The registry
counts each span once and keeps the constant under Foundation.

## Original inventory

The [original 176 FDEs](mapped.tsv) now compare equal across all
127,957 bytes, with zero masks. The [reconciliation](../RE-009-node115-storage-4of4-dec24-scope-reconciliation/)
assigns 88 of those functions to first-party Storage, 72 to other
components and 16 to libraries. An additional 54 first-party Storage
registrations are outside the old list. There is no addition of these
overlapping totals.

The earlier [Foundation insertion twins](../RE-009-i3910-historical-pair/README.md),
[Info API state writers](../RE-009-i3910-statepair32/README.md) and
[Foundation line counter](../RE-009-i3910-archive-dir32/README.md)
covered five functions totaling 8,331 bytes. The remaining 27
registrations below gained 1,019 matching byte positions. The
comparisons preserve each prior candidate, including nested placements.
Some copy selections rely on explicit ordering or locality inferences.
Their held-out bytes check those selections. These experiments use
multiple profiles and do not establish a single equivalent link.

| Comparison | Functions | Bytes | Increase in matching bytes |
| --- | ---: | ---: | ---: |
| [Writers](../RE-009-i3910-writers34/README.md) | 2 | 2,362 | 128 |
| [Save and reopen](../RE-009-i3910-save34/README.md) | 4 | 1,947 | 110 |
| [Files](../RE-009-i3910-files34/README.md) | 6 | 1,760 | 190 |
| [Retries and gate](../RE-009-i3910-retries34/README.md) | 3 | 2,076 | 185 |
| [EVM](../RE-009-i3910-evm34/README.md) | 4 | 3,937 | 108 |
| [Assets and collections](../RE-009-i3910-mapped34/README.md) | 4 | 2,597 | 190 |
| [Library helpers](../RE-009-i3910-libs34/README.md) | 4 | 974 | 108 |

## Additional destination checks

Across the following 51 existing registrations, comparison against the
immediate prior source slices gives 17,012/18,532 equal byte positions
before placement and 18,532/18,532 after placement. The 440 previous
four-byte fields cover 1,760 positions. Some already agreed. The
1,520 changed bytes are a comparison of two source placements against
the same node. No extent or owner is added. The packets separate
compiler-generated bytes from the assumptions used for placement.

| Comparison | Entries | Bytes | Prior fields | Changed bytes |
| --- | ---: | ---: | ---: | ---: |
| [Copies](../RE-009-i3910-twin35/) | 2 | 32 | 2 | 0 |
| [Tables](../RE-009-i3910-table35/) | 6 | 2,350 | 59 | 201 |
| [Format](../RE-009-i3910-format35/) | 2 | 427 | 4 | 16 |
| [Time](../RE-009-i3910-time35/) | 2 | 462 | 22 | 76 |
| [Context](../RE-009-i3910-context35/) | 2 | 1,496 | 62 | 172 |
| [Cleanup](../RE-009-i3910-drop35/) | 3 | 649 | 26 | 92 |
| [Serde](../RE-009-i3910-serde35/) | 3 | 638 | 15 | 53 |
| [Daily and hourly](../RE-009-i3910-liner35/) | 4 | 2,232 | 82 | 295 |
| [Bytes](../RE-009-i3910-bytes36/) | 4 | 965 | 19 | 62 |
| [Directory](../RE-009-i3910-dirs36/) | 3 | 3,695 | 23 | 87 |
| [Buffers](../RE-009-i3910-buf36/) | 4 | 1,848 | 42 | 166 |
| [Lists](../RE-009-i3910-lists36/) | 5 | 1,119 | 28 | 106 |
| [Maps](../RE-009-i3910-maps36/) | 4 | 952 | 21 | 72 |
| [Scalars](../RE-009-i3910-scalar36/) | 3 | 512 | 15 | 44 |
| [Tree insertion and removal](../RE-009-i3910-treemap37/) | 2 | 673 | 2 | 6 |
| [Transaction variants](../RE-009-i3910-envelope-link/) | 2 | 482 | 18 | 72 |

In the comparison below 52 functions went from 50,188 to 53,149 equal positions in
53,167 bytes. The comparison uses the immediate prior candidates,
including intermediate placements. Of 803 original fields, 798 are
resolved. In 49 bodies every byte agrees. Across the remaining three,
five four-byte fields cover 18 differing positions. These are callee
checks and do not extend the component denominator. The numeric and
vector packets also check nine data records totaling 451 bytes.

| Comparison | Entries | Bytes | Fields left | Increase in matching bytes |
| --- | ---: | ---: | ---: | ---: |
| [Cleanup and iteration](../RE-009-i3910-iter37/) | 5 | 698 | 0 | 66 |
| [Archive values and lengths](../RE-009-i3910-rmp37/) | 5 | 6,684 | 0 | 219 |
| [Numeric paths and diagnostics](../RE-009-i3910-numeric37/) | 5 | 2,420 | 1 | 158 |
| [Recursive set clones](../RE-009-i3910-clone38/) | 3 | 3,615 | 2 | 108 |
| [Block conversion](../RE-009-i3910-wire38/) | 2 | 1,190 | 0 | 104 |
| [Transaction lookup](../RE-009-i3910-lookup38/) | 1 | 5,436 | 0 | 321 |
| [Paths and vector growth](../RE-009-i3910-grow39/) | 5 | 3,370 | 0 | 342 |
| [Foundation](../RE-009-i3910-wave639/) | 8 | 6,295 | 2 | 347 |
| [ThinLTO](../RE-009-i3910-thin39/) | 9 | 15,207 | 0 | 528 |
| [Task cleanup](../RE-009-i3910-tokio39/) | 4 | 3,025 | 0 | 465 |
| [Archive helpers](../RE-009-i3910-alt39/) | 5 | 5,227 | 0 | 303 |

A further 45 functions go from 11,265 to 12,018 matching positions
in 12,018 bytes. All 242 remaining fields in those bodies are placed.
The direct-reference scores and the independent placement results are
distinct. For example, the serializer evidence retains ten different
compiler callees and three references to mutable state. The seven new
Rayon metadata extents cover 305 disjoint bytes.

| Comparison | Entries | Bytes | Prior fields | Increase in matching bytes |
| --- | ---: | ---: | ---: | ---: |
| [JSON and MessagePack](../RE-009-i3910-archive40/) | 5 | 2,333 | 56 | 212 |
| [Parallel collection](../RE-009-i3910-rayon40/) | 4 | 2,807 | 50 | 204 |
| [Block cleanup and diagnostics](../RE-009-i3910-wire40/) | 3 | 470 | 15 | 57 |
| [Foundation callers](../RE-009-i3910-wave540/) | 20 | 4,630 | 43 | 160 |
| [Duplicated helpers](../RE-009-i3910-twins40/) | 13 | 1,778 | 78 | 120 |

## Remaining callee fields

The nine following sets compare 127 existing functions with their immediate
prior slices. Across 31,898 bytes, 30,106 matched before and 31,890 match
after placement. Of 493 open fields, 491 are placed. Six additional
non-overlapping data records cover 181 bytes. These functions have other
owners and some appear in earlier tables. In particular the checkpoint
clone now has both cleanup calls placed. Do not sum these snapshots.

| Comparison | Functions | Bytes | Fields removed | Increase in matching bytes |
| --- | ---: | ---: | ---: | ---: |
| [Rust library helpers](../RE-009-i3910-sys40/) | 15 | 5,947 | 39 | 136 |
| [Repeated compiler functions](../RE-009-i3910-fde41/) | 17 | 908 | 31 | 122 |
| [Checkpoint clone](../RE-009-i3910-setter41/) | 1 | 1,205 | 2 | 8 |
| [Tuple helpers](../RE-009-i3910-tuple41/) | 14 | 223 | 14 | 54 |
| [Vendor methods](../RE-009-i3910-vendor41/) | 15 | 7,246 | 97 | 361 |
| [Archive and shell callers](../RE-009-i3910-paths41/) | 22 | 5,933 | 88 | 317 |
| [Foundation link](../RE-009-i3910-link41/) | 14 | 4,131 | 85 | 297 |
| [Cross-component callees](../RE-009-i3910-mixed41/) | 13 | 3,098 | 71 | 255 |
| [Reader helpers](../RE-009-i3910-helpers41/) | 16 | 3,207 | 64 | 234 |

The first archive and shell prediction missed four words. The first
Foundation prediction missed one. The packets preserve those attempts
and the disjoint evidence used in the revisions. The first linked list
layout also failed before the current compiler input was reconstructed.
Two of the repeated-function matches still have differences deeper in
their call graphs. Neither the 126 equal bodies in this comparison nor
the integrated destination counts establish a single equivalent link.

The remaining 36 bytes at the immediate destinations are five calls in
[transaction conversion](../RE-009-i3910-wire40/) at 0x176d6c0 and two
calls each in [the first](../RE-009-i3910-wave639/) and
[second](../RE-009-i3910-vendor41/) U256 decoders at 0x3151e90 and
0x3244cc0. The identical normalized callbacks have different addresses.
Across 1,024 [transaction constructor builds](../RE-009-i3910-txsym41/),
each of the 120 physical order classes admits two assignments that
disagree at all five type positions while matching the selected code,
tables and unwind records. This required controlling the shim's section
for 37 initially unequal pairs. The [two U256 readers](../RE-009-i3910-sym41/)
have 31 direct calls from 15 observed callers, all selecting the path
that excludes the copied sequence. An array can still reach a visitor.
All four orders occur in 129 ordinary links. Explicit ordering can
preserve the method bytes while changing physical unwind records.
These fields stay masked.

The [error paths](../RE-009-i3910-errors41/) exclude six candidate
destructors at separate cleanup instructions under the checked caller
and input conditions. The Join failure at `0x1704275` selects `0x2a01a40`
on normal return and formatting unwind. All eight original dynamic
sites retain their global classification.

Separately, the [Bytes census](../RE-009-i3910-bytes-vtables/) checks
102 open calls. Under its table and compiler assumptions there are
60 possible input tables and 58 possible clone-result tables. The
[static clone replay](../RE-009-i3910-static41/) compares 55 groups of
three methods and their unwind records. In the 46 clones that still had
one field each, 1,230 of 1,380 bytes previously agreed and now all
1,380 agree. The 55 table placements and 275 checked pointer slots
include 110 supplied conversion slots. The 102 instruction sites keep
their open classification.

## Offline implementation checks

The [named-state join](../RE-009-i3910-native-join/README.md) reuses the
admitted frame through selection, live restore, cache handling and root
capture. The [path evidence](../RE-009-i3910-native-state-path/README.md)
and [synthetic fixture](../RE-009-i3910-native-state-fixture/README.md)
check ordering and four checkpoint inputs. The [release trace](../RE-009-i3910-arguments-link/README.md)
separates last-owner cleanup from constructor unwind. The shared build
now uses Foundation registration for both creation and release.
The [release link](../RE-009-i3910-process-lock/) checks a shared argument
cell and the integrated registration byte lock. The [Linux tests](../RE-009-i3910-native-join/)
include 926 passing test executions across overlapping feature
combinations and a separate 256 MiB synthetic transfer. [Archive
admission](../RE-009-i3910-archive-admission/) keeps 128-byte wire
authorizations until conversion. Its checked transactions have a
populated hash in all five variants. The [staged
name draw](../RE-009-i3910-staging-word/) precedes the UTC clock read.
The [snapshot request](../RE-009-i3910-rmp37-l4/) preserves the
two-element positional defaults.
The [SST reader](../RE-009-i3910-blocks41/) decodes dictionary-free LZ4
and LZ4HC blocks with footer versions 0 through 5. Native fixtures and
9,360 additional comparisons cover the two tags. The default writer
still selects Snappy. The [integrated table read](../RE-009-i3910-sst44/)
checks the selected frame, follows the compression dictionary handle
and dispatches LZ4, LZ4HC and modern Zstd with the table's own history.
The same reader handles BZip2 and the observed Z_SOLO initialization
failure. The data handle is supplied. A successful checksum does not
validate a substituted dictionary or unrelated table blocks.
The [EVM suite](../RE-009-i3910-empty-account/) checks deletion of an
empty account, pending storage writes and conditional wrapped-contract
metadata repair. The older logs below use their own source pins.

The [Linux log](linux32b.log) records a one-job offline run with Rust
1.95.0 on x86-64, using the [source list](src32b.sha256) relative to
the repository root. The logged Git HEAD belongs to the cached build
checkout. The selected revision and the applied inputs are recorded
before Cargo runs. All 70 selected node tests, 20 checkpoint-hash tests,
46 archive tests with both features, 22 RocksDB tests and 35 default
archive tests passed. Archive modes share tests. The [archive comparison](../RE-009-i3910-native-archive/)
checked the 838-operation trace and rejected nine corrupt variants.
The [startup selector](../RE-009-i3910-startup-selector/) checks the
marker failure path, including the distinction between receipt and
builder admission. The [options audit](../RE-009-i3910-option-audit/)
covers synthetic tables across all three database roles. The check uses
independently written Rust and temporary databases. There is no execution
of a captured program, no authenticated production database fixture and
no claim that these tests establish whole-node runtime behavior.

## Validation blockers

[Four historical regression checks](historical-before.log) failed after
replacing their active registrations. This Linux log was collected on
`d4566b0aaf` with the checkout prefix removed. The B-tree and
same-extent checks now authenticate the
new placements before checking the retained records. The Wave 4
consolidation test traces the three MessagePack write errors to their
original object digests. The build-mode test preserves the failed
2,399-byte argument candidate alongside the current 2,364-byte match
and 54 compiler fields in the Storage identity test. No historical
packet was rewritten.

The [repeat on Linux](historical-after.log) at `43b70360b1` passed
all 21 tests in the four files. The two daily-writer tests then
[failed](liner-before.log) because they required historical unplaced
hashes in the active rows after the [four Foundation
placements](../RE-009-i3910-liner35/). Both now compare each prior row,
the historical digest, the registered extent and the complete placed
body against its target digest. All [ten checks](liner-after.log)
passed. The local logs omit the checkout prefix.

The [two paired placements](paired-sources.json) were reconciled with
`289efb2a74`. The new upstream initializer at `0x1568de0` and
MessagePack formatter at `0x5c3edf0` match the independent Storage
inputs in all 2,364 and 25 bytes. The upstream registrations remain
active. The test replays both source slices for each function and
checks that it has one active owner.

```sh
python3 -B tools/run_tests.py --only tests/test_btree_layout_census_115.py \
    tests/test_audit_i3929_harness_same_extent_census_115.py \
    tests/test_first_party_wave4_consolidation_115.py tests/test_foundation_build_mode_arguments_115.py
```

The [initializer test](../RE-009-i3910-default42/registry-before.log)
required its original compiler row even after the prior wave-six
placement. The [revised check](../../../tests/test_revm_bytecode_default_115.py)
requires all three original comparisons and verifies each replacement's
source, target and strictly smaller set of fields.

The Storage copy audit at `0x1768680` originally failed while replaying
a prior placement. Upstream now replays retained records in its own
copy audit. We use that implementation. The EVM/Storage table test
checked its historical compiler digest against the current partial
placement. The [updated test](../../../tests/test_evm_db_table_helpers_115.py)
authenticates the archived source, replays each placed displacement,
checks all surviving fields and verifies the complete diagnostic body
against the target digest. This is a consistency check using observed
destinations. It grants no new byte credit to those six EVM entries.

The scalar writer check was still expecting its archived source, and
the RocksDB census mistook seven references to historical inputs for
new intervals. The checks now authenticate the [replacement writer](../RE-009-i3910-a-root-scalars/)
and [the complete input references](../RE-009-i3910-rocksdb-crate-census/).
Overlapping owners, altered offsets and substituted relocations still
fail. Linux replay of the placement test at `a75b51a99d` also exposed a
stale report pin accepted through a repeat measurement of the same
extent. The census now requires both report hashes before treating
a record as an existing input. The test changes and removes both pins,
adds a byte to each report and restores it. Run the focused checks
with the FDE index available.

The Linux rerun also exposed historical digest assertions in the constants,
name-gated cleanup and EVM commit checks. These checks compared the last
placement to an earlier compiler or partially placed source. Their
updated tests follow the retained records, recheck the historical
sources and validate each replacement against its owner and target.
The three ABCI scalar visitors now have a second placement layer.
The [owner replay](../RE-009-i3910-a-root-scalars/replay_owners.py)
verifies the original, intermediate and current slices separately.

```sh
make fde-index
python3 -B tools/run_tests.py --only tests/test_exact_copy_registration_115.py \
    tests/test_storage_a_root_scalars_115.py tests/test_rocksdb_crate_census_3910_115.py \
    tests/test_evm_db_table_helpers_115.py tests/test_constants_enum_visit_bytes_115.py \
    tests/test_storage_name_gated_cleanup_gate_115.py tests/test_storage_i3910_dec24_evm_state_commit_115.py
```

The evidence supports the registered inventory under its stated rules.
The open runtime targets, conditional placements and native boundaries
remain visible. No milestone is raised here.

2026-12-25: 12 of the 142 functions were moved to `foundation` and `abci` (`RE-009-i3910-disputed-owners`). This packet keeps the
scope and owner names it was made with; `edges.py` lists the 12 and requires their new owners in the registry. The live count is in
`RE-009-i3910-storage-function-inventory`: 130.
