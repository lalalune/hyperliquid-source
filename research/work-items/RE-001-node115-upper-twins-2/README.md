# RE-001 node #115 upper-half masked twins, round 2

Second round of the method in `../RE-001-node115-upper-twins/README.md`
(same `build.py` / `verify.py`). Lane: denominator growth across the upper
half of #115 `.text` (VA >= 0x3c04e80).

## What changed from round 1

- Every registered sibling of a masked-identical FDE family is tried (round 1
  used only the first), and FDEs of 16..47 bytes are included (round 1 started
  at 48). Siblings are read through `byte_progress.load_registry`, so sharded
  registry entries are included; round-1 twin windows are never used as
  siblings.

## Observations (binary-backed)

- 207 further unregistered upper-half FDEs qualify against a registered
  sibling's pinned source excerpt and relocation rows: 9,190 bytes, 7 raw-equal,
  38 distinct siblings. 146 of them are shorter than 48 bytes (smallest 16 B);
  each still has non-relocation bytes that must match (`byte_progress.compare`
  refuses an all-relocation body), and the flipped-byte and foreign-body
  negative controls reject all 342 variants.
- Every twin has a direct code edge or `R_X86_64_RELATIVE` data slot, re-decoded
  by `verify.py`. 191 of 323 relocation sites resolve to the same address in
  twin and sibling.
- Component: 27 take the unique component of their registered callers; 180 keep
  the sibling's research allocation. 160 are dependency-tagged (inherited).

## Inferences and unknowns

As in round 1: a twin is another codegen copy of the same body shape; exact
generic parameters and symbol names are unknown. 486 upper-half masked twins
still do not qualify against any registered sibling's relocation rows. Twins
that appear as a window `start` in another work item (151 addresses so far),
or that would be attributed to `fees` (whose serde-debug packet selects every
fees window), are left out.

## Reproduce

    python3 build.py && python3 verify.py

## Rule (h) retirement (2026-12-17)

An audit (`../RE-001-node115-upper-twins/rule_h_audit.py`, output
`../RE-001-node115-upper-twins/rule-h-audit.json` and `rule-h-audit.log`)
found that relocation masking hid different callees or data in most records
of this packet: 104 of 207 records
(5,631 bytes) have at least one PC-relative relocation field
that resolves to a different address in twin and sibling. Reusing the
sibling's source for such a twin is not allowed (rule (h)), so their windows
were removed from the registry. They stay listed in `comparison.json` as
unregistered records; `retired_starts` in the audit names them.

103 records (3,559 bytes) resolve every
masked site to the same address; 41 of them remain
registered (the rest were retired earlier for collisions with other packets).
Counts and statements above this section predate the audit.
