# RE-009 #3910 · Child-list helpers used by Storage root visitors

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The starting [22 ABCI candidates](previous.json) come from
`d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. They retain their owner, ID
and full historical chain. Eight need a replacement. The other fourteen
have empty relocation lists and already compare exactly.

The #115 replay at `289efb2a74` stopped on the two ownership input
hashes. A further 1,323 transfers had been appended and the importer
now handles multiple moves. The [paired replay](owners.py) restores the
pinned 190,690-byte prefix and [prior importer](owner.patch) in scratch,
checks all 27 original inputs and requires the original and current
imports to produce identical proposals. The current ledger is unchanged.

## Text results

| #115 VA | Children | Size | Compiler equal | Wave 2 equal | Final equal | PLT32 fields resolved here |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x41ad070` | 5 | 847 | 828 | 832 | 847 | 5 |
| `0x41ad3c0` | 9 | 1,492 | 1,461 | 1,465 | 1,492 | 9 |
| `0x41ad9a0` | 4 | 712 | 696 | 700 | 712 | 4 |
| `0x41adc70` | 3 | 529 | 516 | 520 | 529 | 3 |
| `0x41ade90` | 6 | 1,001 | 979 | 983 | 1,001 | 6 |
| `0x41ae280` | 2 | 347 | 337 | 341 | 347 | 2 |
| `0x41ae3e0` | 7 | 1,135 | 1,110 | 1,114 | 1,135 | 7 |
| `0x41ae850` | 8 | 1,292 | 1,264 | 1,268 | 1,292 | 8 |
| Eight changed | | 7,355 | 7,191 | 7,223 | 7,355 | 44 |
| All 22 | | 19,010 | 18,846 | 18,878 | 19,010 | 44 |

All 44 held-out slot drops agree. That removes 176 masked bytes and adds
132 raw matches. Eight calls to `_Unwind_Resume` already placed in
[ABCI wave 2](../RE-009-i3923-abci-relocations-wave2-115/) also agree.
[Comparison records](comparison.json) include every difference, predecessor
and source offset into [placed.bin](placed.bin). Only the eight changed
records are proposed. No new range, vtable, data, visitor or unwind claim.

## Selecting the physical cleanup copy

The original [group study](../RE-002-node115-elf-root-groups/) reports
the cleanup destination. This is a reconstruction of that known result
from disjoint inputs, with the competing physical copies tested.

1. [mask.py](mask.py) authenticates the file and reads exterior text only,
   skipping all 22 windows and their alignment tails. It also skips both
   disputed 101-byte callers at `0x2600ae0` and `0x2600b50`. All 24
   unwind entries are excluded from the frame reader. The forecast uses
   neither measured edges, predecessor words, LSDA records nor target body
   digests. The 22 known addresses and lengths are explicit [inputs](queries.json).
   Filling the holes with `00` and `cc` gives identical complete forecasts.
2. The original [Rust source](../RE-002-node115-elf-root-groups/groups.rs)
   emits 20 distinct lengths, one for each payload form and arity from 1
   through 10. Matching by length selects the entire [object](objects.json).
   Its generic 236-byte cleanup has zero disjoint normalized matches.
3. Recompiling the [buffered writer model](../RE-009-node115-abci-root-node-drop/probe.rs)
   reproduces the same eight complete large functions and relocation layouts.
   Its [object graph](payload.json) links each group to the local
   `drop_in_place<Option<Node>>`. Both recursive calls in that definition
   name a second definition in a different translation unit. Both inner
   calls of the second definition point to itself.
4. [graph.py](graph.py) searches every exterior FDE with the 316-byte
   Rust cleanup length. Four agree outside the nine RELA operands.
   `0x23128d0`, `0x3d95590` and `0x5b269c0` call themselves at both
   recursive sites. Only `0x41c70d0` calls the distinct self-recursive
   `0x3d95590` twice and agrees on the other seven bindings. The group
   target follows from this relationship, independently of call frequency,
   address ordering or proximity. The resume import resolves through
   `.rela.plt` and the PLT stub. Each field is the signed little-endian
   value `destination + addend - field_va`.

The [frozen predictions](forecast.json) are sealed separately from
[disjoint caller evidence](relations.json). [compare.py](compare.py)
relinks first, verifies the original and wave-2 records, then reveals the
22 bodies. It checks that the older wave-2 importer still extracts all
eight original sources and masks from the proposal.

## Why the small two-child helper is plausible

This supplemental inference concerns the **group** only. It leaves both
visitors and their individual descriptor addresses unregistered. All
indexes below are zero-based. The [paired launch](choice.py) follows
`[15, 1, 1, 1, 5]` from `0x2b7f5b0` and `0x54423c0` through matched
receiver layouts. The final six widths are `[20, 40, 8, 12, 8, 8]`. The
last tables pair two matching 48-byte allocations with two initialized
24-byte slots. The visible companions `0x5106a90` and `0x5106b40` both
dispatch an eight-byte scalar and then a zero-sized marker. Their first
two GOT targets equal the visit/constructor pair in the corresponding
scalar descriptors, `0x14199b0` and `0x14196d0`. A separate visible
caller `0x22a11e0` invokes the lower initializer then `0x2600b50`.

**Compiler control.** [inline.sh](inline.sh) builds one copy of the Rust
group out of line and another with inlining enabled, using the same
[receiver](inline.rs). Both Rust bodies and the caller come from a
single translation unit in each joint run. The external marker variant
preserves the receiver argument through an opaque method boundary.
The local variant exposes the status calculation to the optimizer.

| Rust model | Outlined caller | Group | Direct companion | Direct without outlined caller |
| --- | ---: | ---: | ---: | ---: |
| Small, external marker | 101 | 311 | 164 | 164 |
| Large, external marker | 101 | 347 | 213 | 164 |
| Writer, external marker | 101 | 347 | 213 | 164 |
| Small, local marker | 101 | 311 | 161 | 161 |
| Large, local marker | 101 | 347 | 206 | 161 |
| Writer, local marker | 101 | 347 | 206 | 161 |

The full 101-byte object outside offsets 15, 36 and 92 agrees with 32
exterior FDEs for every joint model. Only the small external-marker joint
build simultaneously reproduces the 164-byte template at four FDEs
including both visible companions, and an original two-child helper at
`0x262fd80`. The 164-byte template has four fields at 61, 91, 121 and
150. The larger joint builds retain two additional drops and a resume.
All twelve [compiler controls](inline.json) are kept. This inference
depends on a common optimization context. The separate builds all
produce the same 164-byte form with the external marker. The opaque
boundary models the call ABI and gives no proof of the callee body,
the node's compilation units or its concrete payload type.

**Descriptor evidence.** The exterior scan verifies 711 direct calls
from indexed instructions, of which 274 use `0x41ae280` and 239 use
`0x41adc70`. This scan covers more callers than the earlier 469
field/map visitors. Among 2,662 candidate tables, 997 are used by those
711 callers. Of those, 221 are shared. No descriptor has users of both
group forms. Leaving each caller out and using only other users of its
tables gives 591 correct predictions and 120 abstentions.

Of the eleven descriptors with matching empty-marker behavior, only
`0x64531a0` and `0x64531c8` lack both an exterior reference in this scan
and a relative-pointer reference. Under the assumption that the two
omitted callers retain these two tables, their order is unresolved.
The two are equivalent for this test. The visit method separately
occurs with a different constructor in `0x6451780`, used by three
exterior callers. The constructor separately occurs with another
visitor in `0x6437b08`, used by one. All four callers use the small
three-child group. Requiring both votes at the same receiver layout
gives the small form independently of proximity. With arity two the only
small model is the 311-byte helper. Leaving out each table and all its
callers gives 15 correct two-sided predictions out of 15 issued, with
982 abstentions. Allowing a repeated method pair gives 277 correct and
six wrong. The two-sided controls have limited coverage.

**Counterevidence.** All 116 other 101-byte group callers select the
347-byte helper, including the ten exterior scalar-plus-marker analogues.
Following a parent group's form also fails in 21 of 630 transitions to
another grouped visitor. The compiler and descriptor results are
conditional evidence for the small group. No exclusive inference from
caller length, parent class, orphan status or a presumed address order
is justified.

## Unwind and controls

All 22 Rust FDE extents, CFA programs including padding, CIEs with the
personality field normalized and parsed LSDAs agree. The 96 LSDA sites
occupy 568 table bytes. The second writer build differs only by CFA
padding at `0x41ade90`. The [separate position check](positions.py)
was added after the initial comparison. Redacting the 24 bodies and
unwind entries again, the exterior FDE boundaries leave four gaps of
80, 560, 480 and 668 bytes around the 22 helpers. The compiler records
tile each gap in PC order. CIE back-references and initial locations
follow from the flanking entries and function addresses. This reproduces
1,756 of 1,788 raw FDE bytes. Eight LSDA pointer fields remain open.
Their pointed-to bytes were compared at observed addresses.

[Offline results](offline.log) reject all 132 single-field alternate
drop substitutions, 1,408 new displacement bit flips, 19,010 code-byte
changes and 1,756 compared frame-byte changes. They also reject seven
graph mutations, one-sided descriptor votes and changes to each CIE,
CFA and LSDA. No captured program was executed. These scoped comparisons
make no full-node or component completion claim.

## Replay

Run offline from repository root with the pinned artifact. The static
replay used Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.
The optional history check needs the original commit locally.

```sh
p=research/work-items/RE-009-i3910-raygroup43
d=$(mktemp -d)
bash "$p/replay.sh"
python3 -B "$p/compare.py" --history --proposal "$d/proposal.json"
bash "$p/replay.sh" "$d/proposal.json"
```

The Linux x86-64 Rust runs used rustc 1.95.0 and LLVM 22.1.2. Only the
independent synthetic group tests run executable code. [Original tests](compile.log),
[writer builds](payload.log) and [paired controls](inline.log) each
repeated the compilation twice.

```sh
bash "$p/compile.sh" "$d/one"
bash "$p/payload.sh" "$d/typed"
bash "$p/inline.sh" "$d/in12"
bash "$p/inline.sh" "$d/in13"
cmp "$d/in12/inline.json" "$d/in13/inline.json"
```
