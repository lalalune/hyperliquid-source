# RE-001 node #115 upper-half masked twins, round 8

Eighth round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py` as rounds 3 to 7). Lane: denominator growth across
the upper half of #115 `.text` (VA >= 0x3c04e80). This round picks up
siblings other workers registered after round 7.

## Observations (binary-backed, see offline.log)

- Selection: 478 unregistered upper-half FDEs (>= 16 bytes) share a masked
  body key with a registered window; 144 qualify against a registered
  sibling's pinned source excerpt and its recorded relocation rows, 334 do
  not. 113 qualifying twins already appear as a window `start` in another
  work item and 1 would be attributed to `fees`; both groups are left out.
  (The exclusion count in offline.log, 115, also covers 2 twins checked for
  the evidence-relocation variant.)
- 30 records, 10,667 bytes, 11 distinct siblings, none raw-equal, sizes
  16..1,056 bytes, all relocation-qualified; 234 of 348 relocation sites
  resolve to the same address in twin and sibling. 30 negative controls are
  rejected.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot that
  `verify.py` re-decodes against node #115.
- Component: 13 take the unique component of their registered callers; 17
  keep the sibling's research allocation (storage 15, foundation 12,
  transport 3 in total). 25 are dependency-tagged.

## Inferences and unknowns

A twin is another codegen copy of the same body shape; its generic parameters
and symbol names are unknown. These are relocation-qualified comparison
windows that reuse the sibling's candidate bytes, not separate rebuilds.
First-party allocations are inherited research allocations, not ownership
proofs.

## Reproduce

    python3 build.py && python3 verify.py

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 28 of 30 records
(10,597 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

2 records (70 bytes) resolve every
masked site to the same address; 2 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
