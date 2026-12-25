# RE-002 #11389 · Partial: 1 more part-16 function from existing harness builds

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which still-uncompared functions of vendored-crates part 16 ([scope.tsv](scope.tsv)) do the existing
workspace harnesses of other packets already reproduce, when built unchanged?

## Result

**1 function, 1,015 bytes, is equal to #115 outside relocation fields** (899 bytes raw-equal): 0x3f5be40, serde_json
`SeqAccess::next_element_seed::<PhantomData<(User, AbstractionCounters)>>` (v0 harness symbol, [names.tsv](names.tsv)),
from the [p07 JSON state readers](../RE-001-node115-foundation-p07-json-state-readers/README.md) harness built with feature
`second` ([plan.json](plan.json), [build.sh](build.sh)). It is in [census.json](census.json), the body in
[bodies.bin](bodies.bin), the window in `research/byte-windows/vendored-crates-p16-harness-rescan.json`, component
foundation, dependency vendored-crates (monomorphised serde_json code; owners.tsv: `lead crate:serde_json`).
No source code and no gate changes.

The scan also found 0x3d4dac0 and 0x5361760 (1,086 B each, `OracleKindMap<OraclePx>` pretty `Serialize`) in the default
build of the [trading-state encoders](../RE-002-node115-trading-state-encoders/README.md) harness. Another packet
(`node115-fp-i3908-p02g-*`, assets-p02) registered them first, so they are not registered here.

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census
  ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py)). Outputs are in [offline.log](offline.log).
* Observed, negative: the scratch scan in offline.log lists every harness built so far and its hits; most builds
  reproduce no remaining part-16 function, and harnesses that need their own build.sh were not built by the scan.
* Inferred: the element type. Labels are harness names from a v0-mangled build of the same sources whose bodies are
  byte-identical; one body can serve several types of equal layout.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-harness-rescan
DIRS=$(bash $p/build.sh $(mktemp -d))
python3 -B $p/census.py --verify --rebuild $DIRS
python3 -B -m unittest tests/test_vendored_p16_harness_rescan_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
