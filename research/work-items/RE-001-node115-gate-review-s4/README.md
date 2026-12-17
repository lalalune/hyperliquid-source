# RE-001-node115-gate-review-s4

Per-component identity-gate review for Linux x86-64 node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). It is the audit lane's gate decision input for #3929. It joins four committed inputs and measures nothing new. It flips no gate.

## Inputs

Digests are in `review.json` and `offline.log`.

- `research/progress.json`: gate flags and `total_function_windows`.
- `RE-001-node115-identity-readiness/readiness.json`: blockers from the FDE residual ledger (snapshot 2 registry; see that README).
- `RE-001-node115-rule-h-cgu-copy-split/split.json` (da99cd100b): rule (h) verdicts. The columns below count first-party windows only (no dependency tag).
- `RE-001-node115-placed-source-census/census.json` (5f1a34b28e): bytes credited from placed or linked bodies with no unplaced fallback. Rows are keyed by the window's component field, so dependency-tagged windows of that component are included.

The inputs come from different registry commits, so the review is a snapshot and the columns are not one consistent ledger. `review.py --verify` rebuilds `review.json` from the pinned inputs, and once they change it reports that they did.

## Rule

A component is ready for an identity decision only when none of these blockers apply:
- `total_function_windows` is null;
- readiness.json lists a blocker;
- a first-party rule (h) window has the verdict different;
- credit depends on a placed or linked body that has no unplaced fallback.

Ambiguous rule (h) windows are shown in the table but do not block on their own.

## Result (`offline.log`)

| component | identity | total_function_windows | rule (h) different | rule (h) ambiguous | no-fallback placed B | blockers | ready |
|---|---|---|---:|---:|---:|---:|---|
| abci | False | None | 88 / 21246 B | 104 / 13175 B | 32358 | 5 | no |
| action-dispatch | False | None | 3 / 546 B | 0 / 0 B | 708 | 5 | no |
| action-wire | False | None | 346 / 240005 B | 23 / 16341 B | 0 | 4 | no |
| assets | False | None | 33 / 27141 B | 4 / 1666 B | 0 | 4 | no |
| bridge | False | None | 0 / 0 B | 0 / 0 B | 33757 | 4 | no |
| consensus | False | None | 32 / 8051 B | 2 / 274 B | 0 | 4 | no |
| constants | False | None | 0 / 0 B | 0 / 0 B | 11304 | 4 | no |
| dex-registry | False | None | 16 / 78017 B | 6 / 1550 B | 0 | 4 | no |
| evm | False | None | 3 / 1246 B | 0 / 0 B | 17993 | 5 | no |
| evm-rpc | False | None | 0 / 0 B | 0 / 0 B | 2754 | 4 | no |
| exchange | False | None | 2 / 14918 B | 5 / 1073 B | 6678 | 5 | no |
| fees | False | None | 8 / 2982 B | 0 / 0 B | 0 | 4 | no |
| foundation | False | None | 660 / 1143543 B | 246 / 150682 B | 969441 | 5 | no |
| info-api | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| l1-shared | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| node-runtime | False | None | 0 / 0 B | 0 / 0 B | 67548 | 4 | no |
| orderbook | False | None | 5 / 2502 B | 10 / 739 B | 5063 | 5 | no |
| risk | False | None | 2 / 1694 B | 0 / 0 B | 3085 | 5 | no |
| serialization | False | None | 0 / 0 B | 0 / 0 B | 13196 | 4 | no |
| staking | False | None | 0 / 0 B | 0 / 0 B | 804 | 4 | no |
| storage | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| transport | False | None | 0 / 0 B | 0 / 0 B | 29526 | 4 | no |
| vaults | False | None | 10 / 6051 B | 3 / 2484 B | 0 | 4 | no |
| component | identity | total_function_windows | rule (h) different | rule (h) ambiguous | no-fallback placed B | blockers | ready |
|---|---|---|---:|---:|---:|---:|---|
| abci | False | None | 88 / 21246 B | 104 / 13175 B | 32358 | 5 | no |
| action-dispatch | False | None | 3 / 546 B | 0 / 0 B | 708 | 5 | no |
| action-wire | False | None | 346 / 240005 B | 23 / 16341 B | 0 | 4 | no |
| assets | False | None | 33 / 27141 B | 4 / 1666 B | 0 | 4 | no |
| bridge | False | None | 0 / 0 B | 0 / 0 B | 33757 | 4 | no |
| consensus | False | None | 32 / 8051 B | 2 / 274 B | 0 | 4 | no |
| constants | False | None | 0 / 0 B | 0 / 0 B | 11304 | 4 | no |
| dex-registry | False | None | 16 / 78017 B | 6 / 1550 B | 0 | 4 | no |
| evm | False | None | 3 / 1246 B | 0 / 0 B | 17993 | 5 | no |
| evm-rpc | False | None | 0 / 0 B | 0 / 0 B | 2754 | 4 | no |
| exchange | False | None | 2 / 14918 B | 5 / 1073 B | 6678 | 5 | no |
| fees | False | None | 8 / 2982 B | 0 / 0 B | 0 | 4 | no |
| foundation | False | None | 660 / 1143543 B | 246 / 150682 B | 969441 | 5 | no |
| info-api | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| l1-shared | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| node-runtime | False | None | 0 / 0 B | 0 / 0 B | 67548 | 4 | no |
| orderbook | False | None | 5 / 2502 B | 10 / 739 B | 5063 | 5 | no |
| risk | False | None | 2 / 1694 B | 0 / 0 B | 3085 | 5 | no |
| serialization | False | None | 0 / 0 B | 0 / 0 B | 13196 | 4 | no |
| staking | False | None | 0 / 0 B | 0 / 0 B | 804 | 4 | no |
| storage | False | None | 0 / 0 B | 0 / 0 B | 0 | 3 | no |
| transport | False | None | 0 / 0 B | 0 / 0 B | 29526 | 4 | no |
| vaults | False | None | 10 / 6051 B | 3 / 2484 B | 0 | 4 | no |

**Ready for an identity decision: 0 of 23.** Every component is blocked by `total_function_windows` being null, because no component declares a function inventory, and by the readiness-ledger blockers. These components also carry first-party rule (h) failures: abci, action-dispatch, action-wire, assets, consensus, dex-registry, evm, exchange, fees, foundation, orderbook, risk and vaults. The largest are foundation (660 windows / 1.14 MB), action-wire (346 / 240 KB) and dex-registry (16 / 78 KB).

## What each component needs before a decision

1. A declared function inventory (`total_function_windows`) for the full scope, from the component owner, reviewed against the FDE ledger.
2. Retirement or a real rebuild for the windows listed as different in `split.json`. Filter by `component` with no `dependency` and `verdict` set to `different`; each row names its reference window.
3. A decision by the owner on placed credit (#3929 comments). Until then, no-fallback placed bytes cannot count toward identity.
