# RE-001 node #115 upper-half masked twins, round 4

Fourth round of the method in `../RE-001-node115-upper-twins/README.md` (same
`build.py` / `verify.py` as round 3). Lane: denominator growth across the
upper half of #115 `.text` (VA >= 0x3c04e80). This round picks up siblings
other workers registered after round 3.

## Observations (binary-backed)

- 133 further unregistered upper-half FDEs qualify against a registered
  sibling window's pinned source excerpt and its recorded relocation rows:
  63,549 bytes, 52 distinct siblings, 1 raw-equal, smallest 46 bytes.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot,
  re-decoded by `verify.py`; 756 of 1,151 relocation sites resolve to the same
  address in twin and sibling. 200 negative controls are rejected.
- Component: 6 take the unique component of their registered callers; 127
  keep the sibling's research allocation. 24 are dependency-tagged; the other
  109 inherit a first-party allocation from their sibling (largest: abci 44,
  action-wire 28, dex-registry 19).

## Inferences and unknowns

As in round 1: a twin is another codegen copy of the same body shape, and its
exact generic parameters and symbol names are unknown. First-party allocations
are inherited research allocations, not ownership proofs. 183 upper-half
masked twins still do not qualify. Twins appearing as a window `start` in
another work item (172 addresses so far), or attributable to `fees`, are left
out.

## Reproduce

    python3 build.py && python3 verify.py

## Retired windows

While this round was being landed, node115-deps-wave-codec windows from
research/byte-windows/deps-wave-3929.json were registered at 16 of these
starts from independent dependency builds: 0x4126dd0, 0x41270e0, 0x4127f30, 0x4128020, 0x4128200, 0x4128450, 0x41284b0, 0x4128630, 0x41289a0, 0x4128a00, 0x4128ba0, 0x526f060, 0x526fcb0, 0x52707d0, 0x5271560, 0x52716d0.
Those are the stronger evidence, so the 16 records stay in comparison.json but
are not registered; 117 registered windows remain from this packet.

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 112 of 133 records
(58,243 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

21 records (5,306 bytes) resolve every
masked site to the same address; 21 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
