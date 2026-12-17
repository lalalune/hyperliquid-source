# RE-001 node #115 upper-half masked twins, round 3 (prior candidates)

Third round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py`, plus a `sibling_variant` field). Lane: denominator
growth across the upper half of #115 `.text` (VA >= 0x3c04e80).

## What changed from rounds 1 and 2

Many registered siblings now carry linked-image source bytes whose internal
calls are already resolved, with relocation rows only for imports, so a twin
whose internal call targets differ cannot qualify against them. Several of
those windows keep their original compiled-object candidate in
`prior_candidate` (source excerpt plus complete object relocation rows). This
round uses that prior candidate as the sibling source when it has relocation
rows and the same length; all 133 windows here do.

## Observations (binary-backed)

- 133 further unregistered upper-half FDEs qualify against a sibling's prior
  compiled-object excerpt and its recorded relocation rows: 23,821 bytes,
  48 distinct siblings, smallest 19 bytes, none raw-equal (they differ only in
  relocation fields).
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot,
  re-decoded by `verify.py`; 485 of 579 relocation sites resolve to the same
  address in twin and sibling. 188 negative controls are rejected.
- Component: 22 take the unique component of their registered callers; 111
  keep the sibling's research allocation. 15 are dependency-tagged.

## Inferences and unknowns

As in round 1. 347 upper-half masked twins still do not qualify: their
siblings have no object relocation rows covering the differing fields (mostly
linked-image or raw-equal sources), so qualifying them needs a compiled object
for the body, not more matching. Twins appearing as a window `start` in another
work item, or attributable to `fees`, are left out.

## Reproduce

    python3 build.py && python3 verify.py

## Retired windows

b1146ad27 (RE-008-alt-state-decoders) later registered byte-for-byte rebuilt
decoder windows at 0x4d46540, 0x4d46650, 0x4d466e0, 0x4d46870 and 0x4d47040,
which this packet had registered as masked twins. The rebuilt windows are the
stronger evidence, so these five records stay in `comparison.json` as evidence
but are no longer registered: 128 registered windows remain from this packet.

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 31 of 133 records
(7,874 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

102 records (15,947 bytes) resolve every
masked site to the same address; 102 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
