# RE-009 · #3923 · Which history survives a drop that unwinds?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci`, source revision `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
All addresses are unrebased ELF virtual addresses. Static analysis only.

The [live history investigation](../RE-009-node115-abci-history-writes/README.md)
assumed successful return. The [replay wrapper comparison](../RE-009-i3923-abci-rebuild-retention-wrapper/README.md)
identified the split assignment on unwind but left its exception table and
both insertion calls open. This packet checks which descriptor is installed
when **dropping the previous owner** unwinds, after the replacement has
already been produced.

## Evidence

For all twelve calls below, the cleanup stores the same four qwords as
the normal exit from the old owner's drain or drop. In particular, after
a successful split, the caller installs the returned suffix even on this
exceptional edge. It then resumes unwinding. This establishes a local
assignment rule. It does not establish block-level rollback or whether
a valid map can actually panic at each site.

| Context offset and operation | Live call | Live pad | Replay call | Replay pad |
| --- | --- | --- | --- | --- |
| +0x400 collect into deque | 0x2d258b6 | 0x2d274d3 | 0x4dd4706 | 0x4dd4a2e |
| +0x400 promote into tree | 0x2d25b06 | 0x2d2745f | 0x4dd48b6 | 0x4dd4a11 |
| +0x400 replace after split | 0x2d26200 | 0x2d273b2 | 0x5a0465b | 0x5a046d3 |
| +0x3e0 collect into deque | 0x2d26686 | 0x2d2749a | 0x4dce9f6 | 0x4dced1e |
| +0x3e0 promote into tree | 0x2d268a6 | 0x2d273fa | 0x4dceba6 | 0x4dced01 |
| +0x3e0 replace after split | 0x2d26f46 | 0x2d27387 | 0x5a04dab | 0x5a04e23 |

[Records](records.json) retain full frame metadata after resolving
addresses, selected instruction bytes, every call in seven decoded FDEs,
stack outputs, paired store paths and controls. The live parent is
`[0x2d25620,0x2d275c3)`. Both replay selectors at 0x5a07ec0 and 0x5a08720
pass +0x400 to 0x5a03fa0 and +0x3e0 to 0x5a046f0. These in turn pass
the map to 0x4dd45c0 and 0x4dce8b0. The raw and linked labels come from
the earlier [producer analysis](../RE-009-node115-abci-history-writes/README.md).
The type names are inferences.

For producer qwords A, B, C, D in memory order the stores yield
`[A, B, 0, C]` after collection, `[1 << 63, A, B, C]` after promotion
and `[A, B, C, D]` after splitting. For example, 0x2d261dd returns the
split descriptor to the fixed stack frame at +0. The old tree drop
at 0x2d26200 receives +0x408. Its action-zero LSDA entry directs cleanup
to 0x2d273b2. The two stores at 0x2d273c3 and 0x2d273c7 use the destination
saved at stack +0x70 and copy both halves of that descriptor. Normal
stores at 0x2d262a0 and 0x2d262a4 use the same origins and destination.
Cleanup calls 0x2e02160 then reaches the unwind-resume PLT at 0x63f0a50.

The checker intersects register and fixed-stack origins over normal
branch edges from each prologue up to the selected calls. It invalidates
SysV caller-saved registers, discards old iterator and drain output slots,
and models the indicated producer buffer writes. It takes the loop exit
for normal assignment and decodes the exceptional edge from the call's
last byte using the FDE's LSDA. It follows cleanup to unwind resume,
assuming successful returns from cleanup calls. It assumes ABI preservation,
valid producer outputs and no unmodeled writes through aliases. The
compiler can emit a cleanup even when the old value is already empty.
No failure during construction of a replacement, nested cleanup panic,
signal, transitive helper effect or persistent storage behavior is proved.

## Implementation and comparison

[The existing Rust publish probe](../RE-009-node115-part-abci-07-proof/publish.rs)
was built twice as Linux x86-64 objects with rustc 1.95.0. There is one
source body and no Cargo dependency. Both rebuilds returned the same
[unplaced compiler bytes](publish.bin), relocations and frame. Across
two complete wrapper FDEs, zero raw matches, two relocation-qualified,
zero unmatched. Each has 1,650/1,868 raw-equal bytes and 1,648/1,648
outside 54 PLT32 and one GOTPCREL four-byte fields, all addends -4.
The comparison checks operand positions, symbol roles and native
destinations. Rust's five-byte insert forwarding function and its
1,382-byte inner implementation differ from the 1,166-byte native inserts.
No linked address prediction, new byte registration or helper match is claimed.

Both exception tables agree in **21/21 bytes** per wrapper, including
the five-byte protected range at offset 0x6bb and landing offset 0x733.
CIE, personality, range and type lists agree after resolving reference
fields with the repository unwind reader. The object frame program has
four additional terminal DW_CFA_nop bytes in each comparison. These
remain visible in the retained frame bytes. Controls reject all twelve
normal store displacement mutations, twelve exceptional store mutations,
twelve LSDA landing-offset mutations and two threshold plus two exception
table mutations. No captured code was run or modified.

## Remaining inventory

[Snapshot](inventory.json) joins all 2,485 historic inventory rows by
exact start and end to aligned node115 windows across every component.
2,377 extents have a row, including 190 allocated outside ABCI.
[The other 108](uncovered.tsv) total 308,962 bytes, including 14 of
41 source-location rows totaling 68,698 bytes. Of the missing rows,
67 derive from proximity to ABCI. That is an ownership lead only.
The inherited `in_registry` column describes the old inventory.
An aligned comparison says nothing by itself about call binding,
owner, raw equality or an unequal-extent candidate.

Separately, the first-party ABCI selection has 2,334 qualified windows
(529 raw-equal), 849,949 raw-equal bytes out of 898,041. The four Pc
addresses in #3923 have no residual fixed-byte differences on this
revision. [Existing writer evidence](../RE-002-node115-pc-field-writers/README.md)
was replayed using its stored compiler output. No new Pc build is claimed.

## Reproduce

Run from the repository root at the pinned revision. The inventory check
is deliberately bound to that historical catalogue. The other checks are
independent of that snapshot. The [log](offline.log) records command output
from macOS arm64, Python 3.12.14, Capstone 5.0.7, GNU objdump 2.47.20260726
and rustc 1.95.0 with the Linux x86-64 target installed. Rust flags and
source hashes appear in [records.json](records.json). Builds use temporary
directories. No node, probe executable, external data or service is used.

```sh
p=research/work-items/RE-009-i3923-pair23-B-history-unwind
python3 -B "$p/verify.py"
python3 -B "$p/inventory.py"
python3 -B research/work-items/RE-002-node115-pc-field-writers/compare.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

No gate change. The live end-root parent, both replay selectors, complete
transition helpers, checkpoint authentication, native leaf order, matching
roots and full linked identity remain open. The next question is what the
caller retains if the split itself unwinds before returning the suffix.
