# RE-001 node #115 upper-half masked twins, round 5

Fifth round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py` as rounds 3 and 4). Lane: denominator growth across
the upper half of #115 `.text` (VA >= 0x3c04e80). This round picks up siblings
other workers registered after round 4.

## Observations (binary-backed, see offline.log)

- Selection: 517 unregistered upper-half FDEs (>= 16 bytes) share a masked
  body key with a registered window; 282 of them qualify against a registered
  sibling's pinned source excerpt (window or prior_candidate variant) and its
  recorded relocation rows, 235 do not. 87 qualifying twins already appear as
  a window `start` in another work item and 1 would be attributed to `fees`;
  both groups are left out.
- 194 records, 23,951 bytes, 72 distinct siblings, 4 raw-equal, sizes 17..706
  bytes. All 194 are relocation-qualified; 108 of 520 relocation sites resolve
  to the same address in twin and sibling. 330 negative controls are rejected.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot that
  `verify.py` re-decodes against node #115.
- Component: 21 take the unique component of their registered callers; 173
  keep the sibling's research allocation (abci 87, serialization 30, risk 28,
  foundation 19, exchange 18, staking 6, consensus 6). 8 are dependency-tagged.

## Inferences and unknowns

A twin is another codegen copy of the same body shape; its generic parameters
and symbol names are unknown. These are relocation-qualified comparison
windows, not rebuilt source: the bytes are the sibling's candidate bytes and
only the relocated fields differ. First-party allocations are inherited
research allocations, not ownership proofs. 235 masked twins still do not
qualify (the sibling's relocation rows do not cover every differing field).

## Reproduce

    python3 build.py && python3 verify.py

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 186 of 194 records
(20,960 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

8 records (2,991 bytes) resolve every
masked site to the same address; 8 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
