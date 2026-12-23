# RE-001 #3906 · Partial: eight more second-band JSON readers (other part lists) from the p05 harness

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which still unregistered functions of the second JSON reader band (0x3fe0000-0x4130000) does the
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md), built with feature `second` exactly as
[packet C of part 7](../RE-001-node115-foundation-p07-json-second-band/README.md) builds it, reproduce?

## Result

**8 functions, 35,676 bytes are equal to #115 outside relocation fields** (32,850 bytes raw-equal), from 6 compiled bodies.
They are in [census.json](census.json), the bodies in [bodies.bin](bodies.bin). They sit on other part lists
(foundation-p06, vendored-crates-p16/p17, assets-lead); [scope.tsv](scope.tsv) lists them with the
owner the function-owner table (RE-001-node115-function-owners) gives. This packet changes no source code and no gate.

| start | bytes | harness record (v0 symbol) | owner-table type | registered as |
| --- | ---: | --- | --- | --- |
| 0x3fe4f20 | 4,210 | VoteTrackerInner<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, ()> / VoteTrackerInner<ColdHardQuorumPolicy, u64, (), Validator, NoVoter, Signature> | RawSignatureTracker (proved) | foundation / vendored-crates |
| 0x3fe72a0 | 2,659 | MultiSigTracker | MultiSigTracker (proved) | l1-shared |
| 0x4008df0 | 3,286 | UniqueKeyState<(), CValidator, CValidator, ()> / UniqueKeyState<(), Validator, NoVoter, ()> / UniqueKeyState<(), Validator, NoVoter, Signature> | UniqueKeyState (proved) | foundation |
| 0x402b240 | 3,286 | UniqueKeyState<(), CValidator, CValidator, ()> / UniqueKeyState<(), Validator, NoVoter, ()> / UniqueKeyState<(), Validator, NoVoter, Signature> | UniqueKeyState (proved) | foundation |
| 0x4032e70 | 10,706 | SettledOutcomeHistory | SettledOutcomeHistory (proved) | exchange |
| 0x40da1f0 | 3,286 | UniqueKeyState<(), CValidator, CValidator, ()> / UniqueKeyState<(), Validator, NoVoter, ()> / UniqueKeyState<(), Validator, NoVoter, Signature> | UniqueKeyState (proved) | foundation |
| 0x41077e0 | 3,739 | ReferenceOracleConfigs | ReferenceOracleConfigs (lead) | risk |
| 0x411e5d0 | 4,504 | ValueState<Validator, NoVoter, ()> | ValueState (lead) | foundation |

## Method

* [build.sh](build.sh) is packet C's: the p05 harness in place with `--features second`, rustc 1.95.0, ThinLTO, `-C save-temps`.
* `census.py` is packet C's census (the shared JSON census of RE-010: equal length, equal bytes outside relocation fields,
  called functions are unwind-table starts, strings, constants and relocated data compared) with a new scope and one more
  step, `--attribute`.
* Attribution: a window gets the owner-table component (no dependency tag) only when the harness record named by its
  v0-mangled symbol ([names.tsv](names.tsv), from a second build with `-C symbol-mangling-version=v0`) is the type the owner
  table names for that start. 0x3fe4f20 fails that test (harness `VoteTrackerInner`, owner table `RawSignatureTracker`), so
  it keeps the conservative tag of packet C: component `foundation`, dependency `vendored-crates`.

## Observed, inferred, unknown

* Observed: the equality and operand checks above, and an equal unwind record (FDE, CIE, personality, LSDA, types) for
  every window with `tools/unwind_compare_115.py`. All outputs are in [offline.log](offline.log).
* Observed: 0x4008df0, 0x402b240 and 0x40da1f0 are three #115 copies that one compiled body reproduces (each passes the
  operand check on its own callees). The compiler shares one body between readers of equal layout, so a label is a harness
  name, not a proven node name.
* Negative: 0x40b3d90 (7,568 B) and 0x40de060 (17,400 B) have bodies of equal length and equal mnemonics in this build but
  differ outside relocation fields (stack-slot assignment); they are not registered.
* Already registered: the first census also found 0x3fea760 and 0x409edc0; they were registered meanwhile by
  dex-registry-p05-second-rematch.json and are not part of this packet (offline.log).
* Unknown: relocation field values (masked, not produced by a link).

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-json-second-band-b
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_foundation_p07_json_second_band_b_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No captured code was run.
