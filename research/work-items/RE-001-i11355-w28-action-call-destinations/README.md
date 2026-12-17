# RE-001 / #11355 / #3929: withheld Action copies and their call destinations

Worker 28. Static Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
No registry writes, source implementation changes, captured execution or gate requests.
New analysis code is MIT; existing compiled bodies remain in their original packets.

Question: which retained withheld candidates can be attributed through an existing
registered compiled body, and which destination differences or unresolved referents
must be carried into a registry followup?

The source checkout is `c164d8123` (full revision in `inputs.json`). Registry membership
is read directly from fetched main `9daf9eb398a6d9318f8320303a9c3658aa72ce79`, preserving
all existing local commits. Every consumed source evidence file and parser is required
to be byte-identical between the current checkout and that main revision. The replay
pins all input hashes. It never substitutes nearest-neighbour ownership.

## Results

| Disposition | Windows | Bytes |
| --- | ---: | ---: |
| Copy candidates with explicit “callees differ” label | 102 | 33,457 |
| Hold for unresolved data or conflicting source attribution | 64 | 87,805 |
| Already overlap registered windows; do not add duplicate credit | 39 | 18,984 |
| Selected denominator | 205 | 140,246 |

All 205 have zero differences outside the selected source relocation fields, exact
unwind-described extents, a hash-verified compiled source body and a registered
reference window. **Every one has a differing callee body**, not merely different
callee addresses. The 102 candidates inherit 68 `action-wire` first-party allocations,
22 `foundation` / `vendored-crates` allocations and 12 `foundation` / `rust-core`
allocations from their registered source windows. These are source provenance
allocations, not proof of identical generic types or runtime behavior.

Among the 64 holds, 62 have unresolved data-object references and 7 have conflicting
component/dependency allocations among matching source anchors; 5 have both. The
chosen reference in a held row is diagnostic, not a resolved attribution. Every
alternative allocation is retained in `candidate_attributions`.

Across 2,919 operand sites, 398 callee pairs have different FDE lengths and 64 have
same-length code differences outside displacements. Another 1,115 are only
one-level displacement-equivalent, 4 have identical bodies, 588 have the same
address, and 9 have the same dynamic symbol. There are 300 exact literal checks,
114 complete declared jump-table checks, 23 identical data addresses and 304 data
references with unknown object extent/contents. Counts are sites, not unique callees.

For example, copy `0x1c5f5f0..0x1c5f642` uses the registered body for
`node115-alt-action-deserialize-18a66f0`. Its tail jump at `0x1c5f63d` reaches
`0x1c5ebc0` (1,077-byte FDE); the reference tail jump at `0x18a673d` reaches
`0x18a5c80` (789-byte FDE). This is a concrete size divergence. The policy allowing
reuse with differing callees does not make those callees equivalent.

`windows.tsv` is the reviewable per-window attribution/reason table.
`measurements.json` contains every pair, source path/offset/hash, raw-byte equality
count, mask, source index, decoded operand, dynamic relocation, callee comparison,
literal/table check, overlap and disposition. Source record indices address `records`
for the two older generator archives and `sources` for the three explicit lists.
`raw-objdump.txt` preserves twelve independently decoded operand instructions with
exact commands; the replay checks their bytes and destinations.

## Population and exclusions

Select the union of all explicit `rule_h_withheld` rows in the three
`RE-010-i3912-{action-serializers-rmp0814,direct-action-serializers,direct-action-decoders-wave2}`
archives, plus currently unregistered records in the two
`RE-010-alt-action-{serializers,deserializers}` archives. Deduplicate by target interval.
This retains 39 now-covered explicit rows instead of silently dropping them.
There are 166 unregistered selected intervals, 121,262 bytes, on the pinned main.
The local registry initially reported 167; its preserved prior commits differ from
main, so local membership is deliberately not used in the final measurements.

The fourth packet, `RE-010-i3912-direct-action-decoders`, records **64 withheld /
33,672 bytes only as aggregates**, retaining accepted records but no rejected address
list or rejected compiled bodies. Its aggregate is included in the measurements as
an unaddressed population, **not an additional disjoint 64 windows**. Recovering that
original set requires its original build candidates or a separately scoped rebuild.
The issue's 172 / 123,010 denominator is not reproduced by the retained named lists;
this packet does not claim to close #11355 or account for every withheld candidate.

## Method and limits

Decode real `.eh_frame` FDE extents with the repository parser, then fully decode
selected parent ranges with Capstone x86-64 detail mode. An FDE is an unwind-described
range, not proof of a complete source-level function. Bind to a compiled body using
its exact source hash and length; mask only its declared four-byte compiler relocation
fields (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX). Check each field is an actual
rel32 branch/call immediate or RIP-relative displacement at a decoded instruction.
Compute destination as **instruction end + signed disp32**. Resolve GOT references
through `.rela.dyn` RELATIVE addends or exact dynamic symbol tuples.

Callee comparisons use complete available FDE bodies. Equal-sized unequal bodies
are compared after masking decoded rel32 call/jump immediates and RIP-relative
four-byte displacements. This is one level only, not transitive semantic equivalence.
No helper implementations, vtables, exception tables, deeper calls or whole-ELF
identity are established. Indirect calls without compiler relocation fields are
not resolved. Parent bytes outside declared fields remain checked.

Literal checks use their exact declared byte length. Jump tables use every declared
entry as a base-relative signed int32 and compare window-relative destinations.
Unknown data objects at distinct addresses remain unresolved, without guessing
lengths from a 16/64-byte sample. Same data addresses only establish shared referents.
No compiled source was rebuilt; source-body provenance is inherited from the pinned
registered source evidence. Observed masked equality is not literal raw equality;
“copy candidate” is a proposed policy disposition, not new registry credit.

## Reproduce and validation

From the repository root, offline (Python, Capstone and GNU objdump required):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11355-w28-action-call-destinations/replay.py
(cd research/work-items/RE-001-i11355-w28-action-call-destinations && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only and compares all measurements, the pair table and raw
objdump evidence. `--write` regenerates only this packet using the fetched `origin/main`
revision; it performs no fetch. Do not regenerate without reviewing the denominator.
`inputs.json` pins versions and source hashes. `checks.json` records exact commands,
versions, baseline outcomes and the initial corrected draft failure. `replay.log`
contains the successful focused result. Full suite/catalogue validation belongs to
the coordinator as assigned.

Controls reject a non-relocation byte flip and a one-byte shortened extent. A rel32
increment leaves masked source matching intact but changes the independently decoded
destination, and the check detects it. Original artifact bytes are never modified.

Next: review the 102 labeled candidates under the owner's differing-callee policy;
resolve the 62 data-reference holds and 7 attribution conflicts, and recover the
fourth packet's missing candidate list before claiming issue-wide completion.
