# RE-008 #3928 · JSON readers of SpotMeta and OutcomeTracker, four result drops

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: what separates the near misses 0x40a9490 and 0x40de060 of [the second-band packet](../RE-008-node115-json-second-band/)
from the node? Static comparison of compiler output only. Nothing captured or compiled was run.

## Result

**5 functions, 31,966 bytes are equal to #115 outside relocation fields and registered here** (30,544 bytes raw-equal).
Six more equal bodies of the same builds (20,634 bytes: OutcomeTracker 0x40de060, four vote-state readers, one drop) were registered
first by other packets. They are listed under `skip` in plan.json and not counted; rows marked * below.

| start | bytes | harness record |
| --- | ---: | --- |
| 0x40a9490 | 30,958 | `spot_evm::SpotMeta` |
| 0x40de060 * | 17,400 | `oracle_hip3::OutcomeTracker` |
| 0x289ae20, 0x3678c30 * | 753 each | `QuorumStatus<DestinationAndUsd>` |
| 0x289b1a0, 0x36784f0 * | 753 each | `QuorumStatus<UserAndUsd>` |
| 0x1da0200, 0x1da27f0 | 255 each | drop of a `Result<Half<_>, serde_json::Error>` layout |
| 0x1da9270, 0x1daa630 | 249 each | drop of a `Result<UniqueKeyState<…>, serde_json::Error>` layout |
| 0x1d9c060 * | 222 | drop of a `Result<Vec<_>, serde_json::Error>` layout, element is a stand-in |

[build.sh](build.sh) stages the [vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/), [patch.py](patch.py) changes
four records, and the harness is built with and without its feature `second`.

* `TokenInfo.frozen_users` is an optional set without a default attribute. This gives the 0x158-byte list element of the node;
  the plain set with a default gave 0x150. A missing key is then accepted as "none", which serde does for any `Option` field.
* The insertion-ordered map of `OutcomeTracker` starts from `IndexMap::default()`. Building it from an explicit hasher swaps
  one pair of zero stores in both large readers.
* The two vote values are named `UserAndUsd` (10 characters) and `DestinationAndUsd` (17) in the strings the readers refer to.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the recorded four-byte relocation fields. Every direct call lands on an unwind-table
  start; strings, constants and the kind of relocated data agree (counts in [census.json](census.json)); one flipped byte per body is
  rejected. A second build in another directory gave the same bodies.
* Inferred: field types follow from layout and instruction order. Another source form with the same layout and default order would
  give the same code. Drop glue is shared between types of equal layout, so its names are harness names only.
* Components follow the owner table where it names one, otherwise foundation.
* Not checked: that each callee is the matching reader, LSDA contents, vtable entries. Relocation values were not produced by a
  link. No gate changes.

## Still different in the same builds (not registered)

| start | bytes | remaining difference |
| --- | ---: | --- |
| 0x40b3d90 | 7,568 | equal length; stack slots of temporaries only |
| 0x3fe29b0, 0x4068410 | 7,680 | `OrderCore`: order of two zero stores; `and`/`cmp 1` here, `test` in the node, in one cleanup branch (7,682 here) |
| 0x1eb2650, 0x1f268b0 | 7,590 | the low-address copies of the same reader, same difference (7,592 here) |
| 0x1eb84c0, 0x1f21030 | 6,281 | `Level`: two optional keys in swapped slots, and the same cleanup branch (6,283 here) |
| 0x1e68620, 0x1f89dd0 | 4,309 | `VoteTrackerInner`: list element of 80 bytes in the node, 40 here |
| 0x1f0e470 | 17,294 | low-address `OutcomeTracker`, stack frame 0xaf8 against 0xae8 (17,374 here) |

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, GNU binutils, from the repository root.

```sh
p=research/work-items/RE-008-node115-json-spot-outcome
d=$(mktemp -d); bash $p/build.sh $d/b
python3 -B $p/census.py --verify --rebuild $d/b/second,$d/b/plain
python3 -B -m unittest tests/test_node115_json_spot_outcome.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`census.py --write DIRS` regenerates census.json and bodies.bin, `--register` the window shard, followed by `make catalogue`.
