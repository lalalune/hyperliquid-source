# RE-001 node 115: FDE residual ledger, snapshot 3 (issue 3929)

- **Task:** RE-001 (function map), audit issue 3929. Measurement only. No window is registered and no gate is changed.
- **Target:** Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read as data).
- **Method:** `snapshot.py` runs the unchanged classifier of [RE-001-node115-fde-residual-ledger](../RE-001-node115-fde-residual-ledger/README.md)
  against the registry at `83a32ff517` (top-level file plus every listed shard) and writes into this directory.
  Snapshot 2 (registry `669b7cdf0`) stays in place: nine packets (direct-call closure, residual twin classes,
  identity readiness, neighbour attribution and others) read its `residual.tsv`.
- **Terms:** an exact window is a registered node 115 window whose extent equals one FDE extent. The class does not
  say whether the window is raw-equal or relocation-qualified; the registry records that. The bracketed residual is
  an inference for work selection: an uncompared extent whose nearest exact windows on both sides have one owner.

## Reproduce

    python3 -B research/work-items/RE-001-node115-fde-residual-ledger-s3/snapshot.py    # recompute + compare (projection on shallow clones)
    python3 -B research/work-items/RE-001-node115-fde-residual-ledger-s3/delta.py       # snapshot 2 vs 3
    python3 -B -m pytest -q tests/test_fde_residual_ledger_s3_115.py
    bash research/work-items/RE-001-node115-fde-residual-ledger-s3/run.sh > offline.log

## Observations (offline.log, delta.json)

| Measure | Snapshot 2 (`669b7cdf0`) | Snapshot 3 (`83a32ff517`) |
| --- | ---: | ---: |
| node 115 windows in the registry | 84,061 | 96,738 |
| registry union bytes | 32,659,375 | 39,832,248 |
| exact FDE windows, first-party owner | 8,012 | 12,966 |
| exact FDE windows, dependency owner | 76,020 | 83,745 |
| uncompared FDE extents | 51,265 | 38,588 |
| uncompared FDE bytes | 50,025,188 | 42,855,567 |

Per-component first-party exact extents and bytes, and the bracketed-residual counts, are in `delta.json`.
Every one of the 23 components grew. The largest byte gains are foundation (+1.28 MB), action-wire (+0.55 MB),
staking (+0.46 MB), evm (+0.40 MB) and abci (+0.35 MB).

## Audit findings

- **The bracketed-residual ranking is not stable across snapshots.** Exchange went from 1 bracketed residual extent
  to 47, action-wire from 605 to 1,339, assets from 44 to 141. New exact windows bracket extents that used to count
  as mixed-or-edge. The snapshot-2 statement in [identity readiness](../RE-001-node115-identity-readiness/README.md)
  that exchange is closest to a decision (1 extent) does not hold at snapshot 3. Constants is still at 1.
  Neighbour bracketing must not serve as a component denominator. It only orders work.
- **No identity gate can be decided at snapshot 3.** The reason has not changed: no component declares a measured
  function inventory (`total_function_windows` is null for all 23), and 38,588 uncompared extents (42.9 MB) are
  still unowned or owned only by inference.

## Limits

An FDE is an unwind range, not a proven function boundary. Code without unwind information, data, vtables and
relocations are outside this ledger. This packet reuses `ledger.py` without changes. Its digest is pinned in
`MANIFEST.sha256`.
