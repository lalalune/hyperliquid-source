# RE-001: foundation windows whose code names one type owned elsewhere

- Component: foundation (issue 3906). Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Kind: attribution correction. No bytes newly compared, no gate change.

## Observations

`verify.py --seed` read every first-party (no `dependency`) foundation window in the registry and listed the ones whose
code loads, through a RIP-relative `lea` into `.data.rel.ro`, serde derive strings (`<kind> T with N elements`) that
name exactly one type `T`, where `T` is in `RE-001-node115-function-owners/type-owners.tsv` with an owner other than
foundation. The string reader is the one from `RE-001-node115-foundation-type-reader-owners/verify.py`.

67 windows (199,008 B) qualify; `candidates.tsv` freezes that list. Their type owners by basis
(`summary.json`, `offline.log`):

| Basis of the type owner | Windows | Bytes | Action |
| --- | ---: | ---: | --- |
| reviewed (`GossipPriorityGasAuctionChange` -> transport) | 3 | 813 | moved |
| split | 33 | 123,558 | kept |
| ambiguous (owner empty) | 14 | 41,794 | kept |
| layer | 12 | 32,034 | kept |
| pattern | 5 | 19,784 | kept |

The 3 moved windows are the `visit_seq` of `GossipPriorityGasAuctionChange::EnableAndRestart` (`0x1874520`,
`0x2ffbcc0`, `0x48491c0`, 271 B each) registered by RE-010-node115-gossip-gas-auction-change-visit-seq. The same
visitor`s `expecting` for `struct variant GossipPriorityGasAuctionChange::EnableAndRestart` is already registered under
transport (`fp-transport.json`, e.g. `0x292d5f0`). Only `component` changes; id, label and evidence stay. The RE-010
README line "Filed under foundation" is superseded by this move.

## Inference

Same bar as RE-001-node115-foundation-type-reader-owners: one named type and an owner the type table marks
`reviewed` or `file`. Owners with basis split, layer, pattern or none are not settled enough to move code, so those
64 windows stay in foundation. In this registry 5,133 first-party foundation windows (3,436,777 B) name no type this way
and 106 (343,025 B) name a foundation type (scan during this work; not part of the committed outputs).

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-reviewed-type-owners/verify.py           # review.tsv, summary.json
python3 -m unittest tests.test_foundation_reviewed_type_owners_115
```

`--seed` rebuilds `candidates.tsv` from the live registry (after the move it no longer lists the 3 moved windows);
`--apply` applies the move. Needs capstone and pyelftools.
