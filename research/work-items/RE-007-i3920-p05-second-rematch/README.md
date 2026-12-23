# RE-007 #3920 · Partial: two JSON readers on dex-registry part 1 reproduced by the p05 harness (feature second)

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which still-uncompared functions of the dex-registry part-1 work list ([scope.tsv](scope.tsv)) does the existing
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md), built with feature `second`, reproduce?

## Result

**2 functions, 6,423 bytes, are equal to #115 outside relocation fields** (5,897 bytes raw-equal), from 2 compiled bodies.
They are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin). This packet changes no source code and no gate.

| start | bytes | raw-equal | harness record (v0 symbol, see [names.tsv](names.tsv)) | component |
| --- | ---: | ---: | --- | --- |
| 0x3fea760 | 3,782 | 3,486 | UniqueKeyState<Hash32, Validator, NoVoter, ()> (one body for two instances) | foundation |
| 0x409edc0 | 2,641 | 2,411 | TemplateTracker | exchange |

Neither function is dex-registry code; they were on this part list by address proximity only. The components come from
the record table of [RE-001-node115-foundation-json-harness-neighbours](../RE-001-node115-foundation-json-harness-neighbours/plan.json)
(copied into [plan.json](plan.json)) and agree with `RE-001-node115-function-owners/owners.tsv.gz`
(0x3fea760: own-type UniqueKeyState, foundation; 0x409edc0: own-type TemplateTracker, exchange).

## Method

* [build.sh](build.sh) builds the p05 harness in place with `--features second` and `-C symbol-mangling-version=v0`, so the
  compared objects carry the record type in their symbols, which the census attribution reads. No harness file is copied or
  changed. RE-001-node115-foundation-p07-json-second-band reports that v0 and legacy builds give byte-identical bodies; this
  packet compares the v0 objects directly.
* [census.py](census.py) is the p07 second-band census (operand checks of RE-010-alt-trading-state-json-decoders): equal
  length, equal bytes outside relocation fields, called functions are unwind-table starts, strings, constants and relocated
  data compared. It selects only functions of scope.tsv that no other packet registered (12,326 other matches skipped).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields for both; operand counts are in census.json; commands and
  outputs are in [offline.log](offline.log).
* Inferred: the record each reader reads, from the harness symbol. Harness names are stand-ins, and the compiler can share one
  body between readers of equal layout, so a label is a harness name, not a proven node name.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.
* Not reproduced by this build: everything else in scope.tsv, including the RawSignatureTracker JSON readers 0x3f80c30,
  0x3f82010, 0x3f83c50, 0x3f84de0, 0x3f86a60 and the FundingTracker reader 0x40d5a00.

## Reproduce

```sh
p=research/work-items/RE-007-i3920-p05-second-rematch
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_dex_registry_p05_second_rematch_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No captured code was run.
