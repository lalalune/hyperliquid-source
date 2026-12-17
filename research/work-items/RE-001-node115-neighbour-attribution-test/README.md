# RE-001: do neighbouring matches tell which component owns a #115 function?

- Components: all 23. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the counts; inference for what they mean. No gate, owner or window changes.

## Question

The [FDE residual ledger](../RE-001-node115-fde-residual-ledger/README.md) lists 56,393 unmatched functions. Where
the nearest matched windows on both sides share an owner, it names that owner as a lead: 2,045 functions get a
component and 36,076 get "dependency". How often is that right, and can it supply `total_function_windows`?

## Result

No. Two checks use evidence the rule does not use:

- **forward**: 4,246 of these functions were registered after the ledger's snapshot. Their reviewed identity is
  frozen in [reviewed-later.tsv](reviewed-later.tsv) from registry commit `46c4b3189`.
- **locations**: functions that reference panic Locations of first-party files, which name the component.

| Check | Ledger says | Functions | Correct |
| --- | --- | ---: | ---: |
| forward | dependency | 2,367 | 1,722 (73%) |
| forward | foundation | 115 | 42 (37%) |
| forward | mixed | 1,684 | - |
| forward | other component | 80 | 36 (45%) |
| locations | foundation | 223 | 207 (93%) |
| locations | mixed | 1,003 | - |
| locations | other component | 184 | 43 (23%) |

- **A named component is a weak lead.** Outside foundation it is right in 36 of 80 and 43 of 184 cases. In the
  second check, 56 of the misses reference several components. Foundation does well only in the Location check.
- **The function is usually first-party, though.** Of the 195 functions given a component and reviewed later, 162 are
  first-party and 33 are library code.
- **"Dependency" hides first-party code.** 645 of 2,367 were reviewed as first-party. Three packets account for 414:
  root constructors (151), action serializers (133) and root visitors (130). These are small generated bodies that
  the linker placed between library functions. Another 387 such functions reference first-party Locations.

So the 36,076 functions cannot be excluded from component denominators on this evidence, and the 2,045 cannot be added.

## A related correction

The [ownership packet](../RE-001-node115-fde-component-ownership/README.md) treats a function that references only
library Locations as dependency code, which its hold-out found right in 11,387 of 11,875 cases. That does not hold
near first-party code:

| Ledger says | Library Locations only, reviewed later | Dependency | First-party |
| --- | ---: | ---: | ---: |
| a component | 9 | 0 | 9 |
| dependency | 528 | 506 | 22 |
| mixed | 171 | 68 | 103 |

First-party code that inlines `serde` or `alloc` carries their Locations and none of its own.

## Limits

Later reviews are not a random sample. Workers choose what to match, often in batches of similar functions, and
the batches that looked for first-party code lower the dependency score. Read 73% as "far from certain", not as a
rate for all 36,076. Reviewed owners are themselves judgements. The Location check covers only functions with a
panic site, and inlining can carry one file's Location into another module.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-neighbour-attribution-test/score.py
python3 -m unittest tests.test_neighbour_attribution_115
```

Needs Capstone 5.0.7, as the ownership packet does. Four negative controls cover a changed prediction, a changed
review, a missing review and an edited table row. Output is in [offline.log](offline.log).

## Next

Both the position and the caller rule fail, so ownership needs evidence inside each function. The best candidates
are the groups found here: `serde` visitors and serializers can be tied to a type through their field-name and
struct-name strings. [A first scan](../RE-001-node115-decoder-type-names/README.md) finds 3,756 such functions.

## Replaying the historical comparison

The original hold-out compares predictions made before review with the owners
recorded at `46c4b31899b562643b20dda29bab88eb33675175`. The residual ledger
refresh in `8837006943` removed 4,228 of the 4,246 reviewed addresses. Using
the refreshed ledger stops at `KeyError: 21096384` (`0x141e7c0`). Dropping
those observations would bias the result toward cases still unresolved.

[neighbours.tsv.lzma](neighbours.tsv.lzma) preserves only the original start
and prediction columns in their original order, including blank predictions.
The verifier checks the decompressed digest, so shallow checkouts can repeat
the original measurement without Git history. The original scores, review
rows, and current residual ledger remain unchanged. The
[provenance check](replay.log) also reproduced the review table byte for byte
from the registry and 39 shards. Five additional rows repeat a dependency
label at an existing start.

To reproduce the projection in a checkout with history, run from the root

```sh
old=46c4b31899b562643b20dda29bab88eb33675175
path=research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv
git show "$old:$path" | sha256sum
git show "$old:$path" | cut -f1,6 | sha256sum
lzma -dc research/work-items/RE-001-node115-neighbour-attribution-test/neighbours.tsv.lzma | sha256sum
```

The last two digests must agree. This replay measures attribution errors
in the historical cohort only. It makes no new ownership assignments.
