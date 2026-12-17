# RE-001 node #115 upper-half masked twins, evidence-relocation variant

Same method and scripts as `../RE-001-node115-upper-twins-5/`, with one
change: the sibling window carries no `relocations` pointer in the registry,
but the sibling's own evidence packet records the source-object relocation
rows of that function in its comparison record (`relocations`,
`unlinked_relocations`, `placed_relocations` or `placements`). Those rows
are reused here, pinned by path and JSON pointer in `twins.json`.
Lane: denominator growth across the upper half of #115 `.text` (VA >= 0x3c04e80).

## Observations (binary-backed, see offline.log)

- Of the 269 unregistered masked twins that do not qualify with registry
  relocation rows (selection at e778788939), 67 qualify with a sibling's
  evidence-recorded rows; 202 still do not. 2 of the 67 already appear as a
  window `start` in another work item and are left out.
- 65 records, 7,090 bytes, 22 distinct siblings from 10 packets, sizes 21..440
  bytes, all relocation-qualified, none raw-equal; 177 of 207 relocation sites
  resolve to the same address in twin and sibling. 89 negative controls are
  rejected.
- `verify.py` additionally checks that the same rows qualify the sibling's own
  node #115 target against the same source excerpt (65 of 65), so the rows
  belong to that body.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot that
  `verify.py` re-decodes. Component: 6 take the unique component of their
  registered callers; 59 keep the sibling's research allocation (node-runtime
  35, exchange 20, foundation 7, bridge 2, abci 1 in total). 5 are
  dependency-tagged.

## Inferences and unknowns

A twin is another codegen copy of the same body shape; its generic parameters
and symbol names are unknown. The windows are relocation-qualified comparisons
that reuse the sibling's candidate bytes; they are not separately rebuilt.
First-party allocations are inherited research allocations, not ownership
proofs.

## Reproduce

    python3 build.py && python3 verify.py

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 18 of 65 records
(1,963 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

47 records (5,127 bytes) resolve every
masked site to the same address; 47 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
