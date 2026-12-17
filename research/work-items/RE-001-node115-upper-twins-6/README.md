# RE-001 node #115 upper-half masked twins, round 6

Sixth round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py` as rounds 3 to 5). Lane: denominator growth across
the upper half of #115 `.text` (VA >= 0x3c04e80). This round picks up
siblings other workers registered after round 5.

## Observations (binary-backed, see offline.log)

- Selection: 437 unregistered upper-half FDEs (>= 16 bytes) share a masked
  body key with a registered window; 232 qualify against a registered
  sibling's pinned source excerpt and its recorded relocation rows, 205 do
  not. 117 qualifying twins already appear as a window `start` in another
  work item and 1 would be attributed to `fees`; both groups are left out.
- 114 records, 15,393 bytes, 33 distinct siblings, none raw-equal, sizes
  39..607 bytes, all relocation-qualified; 291 of 450 relocation sites resolve
  to the same address in twin and sibling. 147 negative controls are rejected.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot that
  `verify.py` re-decodes against node #115.
- Component: 18 take the unique component of their registered callers; 96
  keep the sibling's research allocation (consensus 53, foundation 40,
  bridge 12, exchange 4, storage 2, node-runtime 2, staking 1 in total).
  11 are dependency-tagged.

## Inferences and unknowns

A twin is another codegen copy of the same body shape; its generic parameters
and symbol names are unknown. These are relocation-qualified comparison
windows that reuse the sibling's candidate bytes, not separate rebuilds.
First-party allocations are inherited research allocations, not ownership
proofs.

## Reproduce

    python3 build.py && python3 verify.py

## Retired windows

While this round was being landed, other packets registered windows at 13 of
these starts, and those windows are kept instead of these. 4 come from
research/byte-windows/fp-consensus.json (RE-008-node115-consensus-identity-batch-16
and batch-18): 0x57dd6f0, 0x5a3a1e0, 0x5a3cfc0, 0x5a56dc0. 9 come from
RE-001-node115-foundation-fde-twins: 0x3cefe60, 0x3d54620, 0x3d83c50,
0x3f1f650, 0x3f29440, 0x3f3be70, 0x452c940, 0x4e4db50, 0x516a430. The 13
records stay in comparison.json but are not registered; 101 registered windows
remain from this packet.

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 95 of 114 records
(13,008 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

19 records (2,385 bytes) resolve every
masked site to the same address; 17 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
