# RE-001 node #115 upper-half masked twins, round 9

Ninth round of the method in `../RE-001-node115-upper-twins/README.md`, now
with rule (h) applied: a twin reuses its sibling's source only when every
relocation-masked site resolves to the **same destination** in twin and
sibling (same callees, same .rodata and GOT slots). Lane: denominator growth
across the upper half of #115 `.text` (VA >= 0x3c04e80).

## Observations (binary-backed, see offline.log)

- Selection: 494 unregistered upper-half FDEs (>= 16 bytes) share a masked
  body key with a registered window; 126 qualify against a registered
  sibling's pinned source excerpt and relocation rows (3 more through the
  evidence-relocation variant, not used this round). 88 appear as a window
  `start` in another work item (mostly the RE-002 serde_json
  linked-comparison packets) and are left out; mentions inside FDE descriptor
  objects (`cie`/`fde` keys, `target_fde`) no longer count as staging.
- 40 records were paired; only **8 records / 598 bytes** pass rule (h). The
  other 32 (13,422 bytes) call or reference something else at one or more
  masked sites and are not registered.
- Kept: 8 records, 6 distinct sibling bodies, 19 relocation sites, all 19
  resolve to the same address; none raw-equal; 14 negative controls rejected.
  Components: bridge 2 (0x3d56900, 0x3d57190, 204 B each), foundation 5
  (rust-alloc 4, rust-core 1, dependency-tagged), storage 1 (rust-core,
  dependency-tagged). So 6 of the 8 are upstream code, not first-party credit.
- `verify.py` now asserts rule (h) for every record.

## Inferences and unknowns

A twin with identical destinations is a duplicate codegen copy of the same
body; its symbol name is unknown. These windows reuse the sibling's candidate
bytes; they are not separate rebuilds. Bridge allocation is inherited from
the sibling, not an ownership proof.

## Reproduce

    python3 build.py && python3 verify.py
