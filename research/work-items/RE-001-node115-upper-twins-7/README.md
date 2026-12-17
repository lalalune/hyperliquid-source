# RE-001 node #115 upper-half masked twins, round 7

Seventh round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py` as rounds 3 to 6). Lane: denominator growth across
the upper half of #115 `.text` (VA >= 0x3c04e80). This round picks up
siblings other workers registered after round 6.

## Observations (binary-backed, see offline.log)

- Selection: 597 unregistered upper-half FDEs (>= 16 bytes) share a masked
  body key with a registered window; 217 qualify against a registered
  sibling's pinned source excerpt and its recorded relocation rows, 380 do
  not. 117 qualifying twins already appear as a window `start` in another
  work item and 1 would be attributed to `fees`; both groups are left out.
  (The exclusion count in offline.log, 119, also covers 2 twins checked for
  the evidence-relocation variant.)
- 99 records, 18,622 bytes, 59 distinct siblings, 2 raw-equal, sizes 66..644
  bytes, all relocation-qualified; 314 of 508 relocation sites resolve to the
  same address in twin and sibling. 145 negative controls are rejected.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot that
  `verify.py` re-decodes against node #115.
- Component: 30 take the unique component of their registered callers; 69
  keep the sibling's research allocation (foundation 73, dex-registry 11,
  consensus 11, evm 1, storage 1, abci 1, action-dispatch 1 in total).
  79 are dependency-tagged.

## Inferences and unknowns

A twin is another codegen copy of the same body shape; its generic parameters
and symbol names are unknown. These are relocation-qualified comparison
windows that reuse the sibling's candidate bytes, not separate rebuilds.
First-party allocations are inherited research allocations, not ownership
proofs.

## Reproduce

    python3 build.py && python3 verify.py

## Retired windows

While this round was being landed, other packets registered windows at 7 of
these starts, and those windows are kept instead of these. 4 come from
RE-011-alt-evm-decoders: 0x3da5c30, 0x4358000, 0x59583b0, 0x5b4f780. 3 come
from RE-002-node115-deps-wave-alloy-serde: 0x4854640, 0x4865030, 0x4e176c0.
The 7 records stay in comparison.json but are not registered; 92 registered
windows remain from this packet.

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 87 of 99 records
(15,723 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

12 records (2,899 bytes) resolve every
masked site to the same address; 12 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
