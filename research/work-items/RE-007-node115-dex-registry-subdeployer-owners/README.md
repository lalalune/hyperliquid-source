# RE-007 #3920 · Owners of the outcome sub-deployer serializers registered under dex-registry

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All 17 rows move. Ownership only: no window is added, rebuilt or re-compared, and no byte count changes. The 17 rows are the
registered first-party dex-registry windows labelled `Fam33` or `SubDeployerAllow` (selected with the owners they
had before the moves recorded in RE-001 `moved-windows.tsv`).

| Rows | Bytes | Rule | Decided owner |
| ---: | ---: | --- | --- |
| 9 | 3,489 | E: the five variant names loaded in the body equal the VARIANTS slices 0x643ae90, 0x6476260, 0x649c398; type `OutcomeSubDeployerActionVariant` | exchange (type-owners.tsv, reviewed) |
| 3 | 1,887 | E2: two names loaded, the rest stored inline; the names lie in 5-entry and 13-entry slices, and the body's jump table has 5 arms, which leaves only `OutcomeSubDeployerActionVariant` | exchange |
| 2 | 1,365 | S: the same instructions (displacements masked) as two registered action-wire copies each (0x469d9d0 and 0x2d1c2c0, 0x469d780 and 0x2d1bd20, labelled outcome `SetSubDeployerInput`), keys `variant`, `user`, `allowed`, and the variant field is written by an E or E2 row | action-wire |
| 3 | 969 | G: JSON writers 0x2d1b8c0, 0x2f15640, 0x5362880 (keys variant, user, allowed); each has one direct caller, a generic rmp/serde window, whose only caller is an action-wire `OutcomeDeployOperation` serializer (0x29032d0, 0x2f10d70, 0x50c5a90) | action-wire |

## Observations

- 0x4d7ca30 writes `registerAndAssociateNamedOutcomeFromTemplate`, `settleQuestion`,
  `registerStandaloneOutcomeFromTemplate`, `settleOutcome`, `registerQuestionFromTemplate` (offline.log).
  These are the outcome deploy sub-actions; `struct DeployerState` was already shown to be outcome-deployer state
  ([deployerstate-owner](../RE-007-node115-dex-registry-deployerstate-owner/README.md)).
- The 629-byte writers 0x275c1f0, 0x3c0bab0, 0x4d7cb00 load only two names with lea; the other three are stored inline
  (movups). Both lea names also occur in the 13-entry `OutcomeDeployOperation` slices, so the subset search alone is
  ambiguous (negative.py). Each body indexes one jump table of 5 arms (offline.log), which matches only the 5-entry slices.
- The type name of the 5-entry slices is a prefix match (the name load has no length immediate), as in
  [outcome-owners](../RE-007-node115-dex-registry-outcome-owners/README.md).
- The S rows were registered by [outcome-subdeployer-writers](../RE-001-node115-outcome-subdeployer-writers/README.md)
  as `SubDeployerAllow`; their twin copies were already action-wire. Identical bodies now have one owner and one label.

## Inference and limits

- Owner names follow the RE-001 type table and the existing registrations of twin copies; they are not new proofs of
  the source module. The Rust identifier `SubDeployerAllow` is not found in the binary and is dropped from the moved labels.
- `replay.py` of outcome-subdeployer-writers and the serialize-relocations generator still write component dex-registry
  if re-run with registration; the moves are recorded in RE-001 `moved-windows.tsv` so restore-based packets keep replaying.
- The G rows are labelled outcome `SetSubDeployerInput` because their keys equal that struct and their callers serialize `OutcomeDeployOperation` (setSubDeployers); the Rust type name of the element is inferred.

## Reproduce

Check (prints RESULT PASS), re-derive decisions.json, re-apply the moves to the shards, run the test:

```
python3 -B research/work-items/RE-007-node115-dex-registry-subdeployer-owners/verify.py
python3 -B research/work-items/RE-007-node115-dex-registry-subdeployer-owners/verify.py --write
python3 -B research/work-items/RE-007-node115-dex-registry-subdeployer-owners/verify.py --apply
python3 tools/run_tests.py --only tests/test_dex_registry_subdeployer_owners_115.py
```
