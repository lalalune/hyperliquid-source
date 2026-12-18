# RE-004 node 115 fees callee owners (issue 3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: the fees mapped inventory (`RE-004-node115-fees-mapped-inventory`, 270 FDEs) reported
68 directly called functions that were neither in the inventory nor compared, with no owner.
Issue 3913 asks to assign them or record who owns each.

## Observations (re-derived by `check.py` on the registry of this commit)

- The same E8 scan over the same 270 FDEs, minus callees now registered as node115 windows,
  leaves **50** uncompared callees (50,823 bytes). The other 18 were registered since.
- Each callee is joined with `RE-001-node115-function-owners/owners.tsv.gz`:

| Class | Owner | Callees |
| --- | --- | ---: |
| lead | component:fees | 7 |
| lead | component:assets | 6 |
| lead | component:abci | 3 |
| lead | component:dex-registry | 2 |
| lead | component:risk | 1 |
| proved | component:risk | 2 |
| lead | crate:serde_json | 11 |
| lead | crate:rmp_serde | 2 |
| lead | sysroot:std | 2 |
| proved | sysroot:core | 1 |
| unknown | none | 13 |

Per-callee rows (start, bytes, fees callers, class, owner, rule) are in `records.json` and `offline.log`.

## Inference and leads

- Only 7 callees are fees leads; 16 are dependency code (serde_json, rmp_serde, sysroot),
  14 belong to other components by the owner table, 13 have no owner yet.
- Two of the unknown callees, `0x277e390` and `0x50f0280` (755 B each), are called by the
  per-user rate selection bodies `0x2beafb0` and `0x54c2af0`/`0x54c4510`; they are helpers to
  solve together with that core item.
- `0x593be40` and `0x593cad0` (3,206 B each) are called only by `0x54c6a10` and `0x54c6c90`
  (the bodies labelled daily_fee_sweep whose owner is unproven, see corrections-2).

## Limits

- "lead" rows are the owner table's leads, not proofs. This packet does not prove ownership;
  it records the table's answer for each callee so the list is no longer unowned.
- The callee set shrinks as windows are registered; `check.py --write` refreshes it.

## Reproduce

    git lfs pull
    python3 -B research/work-items/RE-004-node115-fees-callee-owners/check.py
