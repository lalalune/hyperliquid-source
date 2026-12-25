# RE-008 #3928 · Partial: JSON state readers matched by their newtype fields

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which source differences keep the serde_json readers of the staking state (`Staking` 0x408c260, `EpochState`,
`CValidatorStakes`, `L1VoteStakes`, `ActionTracker`) from the bodies the
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md) already emits?

## Result

**5 functions, 11,340 bytes are equal to #115 outside relocation fields.** None was registered before. All are in
[census.json](census.json); the compiled bodies are in [bodies.bin](bodies.bin).

| extent | bytes | body |
| --- | ---: | --- |
| 0x4050b60..0x4052345 | 6,117 | `struct ActionTracker with 4 elements` |
| 0x4cf8ae0 | 3,024 | `BTreeMap` bulk append of the token rows |
| 0x3f71750 | 1,203 | sequence element, address and nonce set |
| 0x36571a0 | 742 | `DedupSortedIter::next` of the reference-oracle rows |
| 0x3f28f40 | 254 | drop of a sequence result |

The same build also reproduces readers that other packets registered first (`Staking`, `SpotMeta`, `EpochState`,
`CValidatorStakes`, `L1VoteStakes`, `DeployerState`, `OutcomeTracker`, `SettledOutcomeHistory`, the outcome action
arguments); they are not counted here, and this packet only records which fields made them match. Six more equal bodies
are listed in `plan.json` under `left_to_others`: another worker had claimed them, so they are neither saved nor counted.

## What made them match

A near miss with the same instruction sequence but other stack slots is a missing or an extra newtype around one field:
the extra `deserialize_newtype_struct` layer changes the order of the stack objects. [fields.patch](fields.patch) is the
whole source change against the p05 harness; [build.sh](build.sh) applies it to a copy. Observed effect of each change:

| field | was | is | reader before -> target |
| --- | --- | --- | --- |
| `L1VoteStakes.vas` | `L1Map` | newtype over it | 3,945 -> 3,933 B |
| `ActionTracker.vtr` | `VoteTracker` newtype | its inner record | 6,117 B after change |
| `EpochState.start_time` | required | `serde(default)` | 3,919 B after change |
| `Staking.epoch_duration_seconds` | default 3,600 | default 3,153,600,000 s (100 x 365 days) | immediate `0xbbf81e00`, two places |
| `DeployerState.sd` | `L1Map` | newtype over it | 5,880 -> 5,888 B |
| `TokenInfo.frozen_users` | `BTreeSet` | `Option<BTreeSet>`, default | `SpotMeta` rows 0x150 -> 0x158 bytes |
| `Vault.lockup_duration` | default 4 days | required | 13,309 -> 13,315 B |
| `*.keyword_to_hint`, `keyword_to_value` | `L1Map` | `UnvalidatedMap` | 7,568 B with 56 other bytes; 3,685 -> 3,661; 5,269 -> 5,177 |
| `question`, `outcome` arguments | `Unvalidated<u64>` | `Unvalidated<Question>`, `Unvalidated<Outcome>` | 5,332/5,348 -> 5,344 B |
| default of the sequenced map | `IndexMap::with_hasher(..)` | `IndexMap::default()` | order of two zero stores in `OutcomeTracker`, one `xor` in `SpotMeta` |

`CValidatorStakes` needs a second user of `BTreeSet<CValidator>` in the crate (`walk_set::<CValidator>`), after which the
map drop is inlined as in the target.

## Controls

* Codegen units: the unchanged source was built with 8, 12, 16, 24, 32 and 64 units. `Staking` had the target's
  instruction sequence only with 12; the harness patch fixes `codegen-units = 12`. This says how LLVM saw the
  crate here; it does not state the node's own setting.
* Negative: one-field variants that did not match were kept out. For `SettleQuestionArgs` seven newtype subsets were
  compiled: only those with `question` wrapped (and optionally the set) are equal; the nearest others are 5,332 and 5,348 bytes.
  For `Vault` eleven single-field wraps with the old default all fail (the two of 13,315 bytes differ in over 10,000 bytes).
* Overlap: `census.py` refuses extents that another packet registers.
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Two separate builds in different directories reproduce all 5 bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census (called
  functions are unwind-table starts; strings, constants, jump tables and relocated data compared). Record names and
  element counts come from the target's error texts
  ([decoder type names](../RE-001-node115-decoder-type-names/functions.tsv)); field names are string constants in the bodies.
* Inferred: which fields are newtypes. Only the presence of a wrapper is observable; its name (`Stakes`, `SubDeployers`) is
  mine. `Unvalidated<Question>` could be any newtype of an 8-byte integer. For fields where both forms give the same body
  nothing is claimed.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Attribution: readers whose record is named by the target are credited to that record's component as in the earlier JSON
  packets; the rest are `foundation` with their crate as dependency.
* Still open, nearest body of this build: `AbstractionCounters` 0x4052350 (4,584 of 4,584 bytes, six zero stores differ),
  `OrderCore` 0x3fe29b0 and 0x4068410 (7,682 of 7,680), `ReferenceOracle` 0x3ff7d80 (8,996 of 8,953), `TokenInfo` 0x4109400
  (16,687 of 16,869), `PerpUserState` 0x40bcb50 (7,403 of 7,492).

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-staking-json-newtype-readers
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; about 1.5 minutes
python3 -B $p/census.py --verify --rebuild $d/t/release/deps
python3 tools/run_tests.py --only tests/test_node115_staking_json_newtype_readers.py
```

Static analysis only; the captured node was never executed.
