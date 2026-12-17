# RE-001 node #115 upper-half masked twins

Lane: denominator growth across the upper half of #115 `.text`
(VA >= 0x3c04e80, the midpoint of `.text` 0x1419300 + 0x4fd7700).

## Observations (binary-backed)

- 475 complete #115 `.text` FDEs at or above the midpoint had no comparison
  window. Each one's bytes, outside the four-byte fields of the sibling's
  recorded source-object relocations, are identical to an already registered,
  relocation-qualified sibling FDE of the same length (198 distinct siblings).
- Reusing the sibling's pinned source excerpt (copied byte-for-byte into
  `bodies.bin`) and the sibling's own relocation rows, the repository comparison
  (`tools/byte_progress.compare`) qualifies all 475: 161,885 bytes, 8 raw-equal.
- Every twin has at least one real reference in #115: a direct call/jump or
  RIP-relative `lea` decoded at its site, or an `R_X86_64_RELATIVE` data slot
  (vtable/function-pointer table) whose addend is the twin's start.
  `edges.json` lists up to 64 of each; `verify.py` re-decodes every one.
- Of 3,381 relocation sites, 1,936 resolve to the same address in twin and
  sibling; the rest resolve to different addresses (columns in
  `comparison.json` `site_values`: source offset, sibling target, twin target).

## Inferences

- A twin is a separate codegen copy of the same generic body shape (another
  monomorphization or another codegen unit's copy). The source body is the
  sibling's compiled code; differing relocation targets mean the twin binds
  other callees/data (e.g. a different element type's drop or vtable). This is
  the repository's relocation-qualified standard, not a claim that the twin is
  the sibling's exact instantiation.
- Component: when a twin's registered callers all belong to one component, the
  window takes that component (94 windows, 33 of them differing
  from the sibling allocation); otherwise it keeps the sibling's
  research allocation. `attribution_basis` records which. Dependency tags are
  inherited from the sibling (348 dependency-tagged, 127 untagged).

## Unknowns

- Exact generic parameters / symbol names of each twin.
- Whether the differing relocation targets are themselves twins of the
  sibling's targets (not checked here).
- 463 further upper-half masked twins did not qualify against the first
  registered sibling's relocation rows and are not registered.
- 138 further qualifying twins are left out: 137 appear as `start` of a staged or
  recorded window in another work item, and 0x509d1c0 (sole caller in a
  `fees` window) would enter the fees serde-debug packet's full-component
  selection; they are left to those packets.

## Reproduce

    python3 build.py    # from twins.json + edges.json + registered sibling sources
    python3 verify.py   # digests, qualification, edges, 686 negative controls

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 402 of 475 records
(146,757 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

73 records (15,128 bytes) resolve every
masked site to the same address; 47 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
