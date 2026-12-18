# RE-001 #3906 · Partial: second-band JSON readers of foundation part 7

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which functions of foundation part 7 ([scope.tsv](scope.tsv)) are reproduced by the existing
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md) when it is built with its feature `second`?

## Result

**17 functions, 78,045 bytes are equal to #115 outside relocation fields** (72,064 bytes raw-equal), from 16 compiled
bodies (0x404db80 and 0x40ead90 share one body). They are in [census.json](census.json), the bodies in [bodies.bin](bodies.bin).
The rest of part 7 is open; this packet changes no source code and no gate.

| start | bytes | record named by the harness symbol |
| --- | ---: | --- |
| 0x403d680 | 5,156 | SendToEvmData |
| 0x4041a60 | 4,216 | ValueState<Validator, CValidator, ()> |
| 0x4048d10 | 3,994 | MidToSpotOracleEmaTracker |
| 0x404af50 | 4,875 | Delegations |
| 0x404db80 | 3,860 | UniqueKeyState<UserUsd, Validator, CValidator, ()> |
| 0x404eaa0 | 5,385 | PendingWithdrawals |
| 0x4053e80 | 5,558 | ReferrerState |
| 0x405cc80 | 5,135 | SpotUserState |
| 0x40a2420 | 9,934 | FeeSchedule |
| 0x40a4af0 | 3,596 | ValidatorState |
| 0x40b2660 | 4,216 | ValueState<H160, NoVoter, Time> |
| 0x40be8a0 | 2,504 | OraclePx |
| 0x40c3180 | 4,236 | ValueState<CValidator, CValidator, ()> |
| 0x40ead90 | 3,860 | UniqueKeyState<UserUsd, Validator, CValidator, ()> |
| 0x40f88e0 | 4,195 | VoteTrackerInner<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()> (two harness symbols share the body) |
| 0x410ec40 | 6,557 | EpochTracker<CValidatorStakes> |
| 0x4125410 | 768 | UsdcNtlScaleSerde (deserialize_tuple_struct) |

## What made them match

* These readers sit in the second band of JSON readers (0x3fe...-0x412...). The default build of the p05 harness emits only
  first-band bodies; its nearest body for 0x40ead90 was 3,603 bytes against 3,860 (it called the `serde_json::Error` drop and
  the `L1Map` drop out of line). With feature `second` (a second never-inlined user of `drop_in_place::<io::Error>`, see
  the shared findings) the same harness emits bodies equal in length and in every byte outside relocation fields.
* [build.sh](build.sh) builds the p05 harness in place with `--features second`; no harness file is copied or changed.

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census
  (called functions are unwind-table starts; strings, constants and relocated data compared). Numbers are in [offline.log](offline.log).
* Inferred: the record each reader reads. The labels give the harness type from a second build of the same harness with
  `-C symbol-mangling-version=v0` whose bodies are byte-identical ([names.tsv](names.tsv), `census.py --names`). Harness
  type names are stand-ins from earlier packets (the node calls one of them `UserAndUsd`, the harness `UserUsd`), and the
  compiler can share one body between readers of equal layout, so a label is a harness name, not a proven node name.
* Attribution follows the p05 packet: component `foundation`, dependency `vendored-crates` (monomorphised serde_json code).
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* Not reproduced by this build, still open on part 7: 0x405be20 (3,669 B), 0x40b5b20 (Bridge2, 16,812 B),
  0x40fd150 and 0x4000c30 (HashSignatureTracker, 9,410 B each); their nearest bodies are below 0.41 normalised similarity.
* The same build matches 53 more unregistered functions on other part lists. They are not registered here.

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-json-second-band
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_foundation_p07_json_second_band_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the output of these commands. No captured code was run.
