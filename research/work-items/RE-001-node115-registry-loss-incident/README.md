# RE-001 node 115: registry-loss incident at merge 2b3694743 (issue 3929)

Status: incident record for `tools/registry_loss.py`. It is not a byte-identity packet and credits no windows.

## Blocker this records

Merge `2b3694743` (2026-12-17 06:08Z, parents `36fb4ed411` and `1aa5c00fc4`, merge base `931325e416`)
resolved conflicts by taking one side. The merged byte-window registry dropped ids that neither
parent had removed, and it set edited records and whole files back to the base. `make verify`
stayed green because each kept window was still self-consistent. Nothing in the tree detected the
loss, so `tools/registry_loss.py` (commits `b2b16220bd`, `cf33dc5d85`, `dedfa22be8`) was added as a
read-only guard. This work item holds the commands and outputs behind that decision. They were
missing until now (review finding, low).

## Observations (offline.log)

- `registry_loss.py --merge 2b3694743`: 385 ids lost, 0 superseded by a same-extent id, 1,262 window
  records set back to the base value. Exit 1.
- With `--files`: 662 non-generated files set back to the base.
- Negative control `--merge 78f39166a --files`: 0 lost, 0 reverted, 0 files. Exit 0.
- `check_missing.py 2b3694743^1 9375c263ec^1`: 0 missing. By then the ids had been restored by follow-up
  commits, among them `a3044740d7` (orderbook packets) and `dfd24846cd` (Exchange row 26).
- `check_missing.py 2b3694743^1 9375c263ec`: 36 missing, all `node115-alt-action-serialize-*`, none covered.
  The owner commit `9375c263ec` drops them on purpose, as functions matched only by the older source
  after a clean rebuild. They are not merge losses.
- `2b3694743^1 -> HEAD`: 41 missing ids = those 36 plus 5 `alt-action-serialize` windows whose exact
  extents are now held by `node115-i8595-is-*` ids (same-extent supersessions).

## Inference

All window coverage that the merge lost had been restored on main before `9375c263ec`. The 41 ids
missing at the time of this record are explained by one deliberate removal and five same-extent
supersessions.

## Unknowns / limits

- `registry_loss.py` compares ids and blob ids only. It does not re-run any byte comparison.
- The 662 reverted files were checked by id and spot checks (orderbook, Exchange row 26 restorations), not one by one.
- These scripts read old revisions with `git show` and need a full clone. This packet therefore has no unit
  test that runs on a shallow checkout.

## Reproduce

    bash research/work-items/RE-001-node115-registry-loss-incident/run.sh > offline.log
