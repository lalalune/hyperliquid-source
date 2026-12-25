# RE-002 #11389 · Partial: 4 JSON sequence readers of vendored-crates part 16 from the p05 harness's second band

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which still-uncompared functions of vendored-crates part 16 ([scope.tsv](scope.tsv)) does the existing
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md), built with its feature `second`,
reproduce? The [foundation part 7 packet](../RE-001-node115-foundation-p07-json-second-band/README.md) noted that this
build matches unregistered functions on other part lists; this packet registers the ones on part 16.

## Result

**4 functions, 3,285 bytes are equal to #115 outside relocation fields** (2,874 bytes raw-equal), from 3 compiled
bodies. They are in [census.json](census.json), the bodies in [bodies.bin](bodies.bin), the windows in
`research/byte-windows/vendored-crates-p16-json-second-band.json`. No source code and no gate changes.

| start | bytes | harness symbol (v0, [names.tsv](names.tsv)) | component |
| --- | ---: | --- | --- |
| 0x3f5c240 | 1,104 | serde_json `SeqAccess::next_element_seed::<PhantomData<(User, Vault)>>` | foundation |
| 0x3fc1750 | 735 | serde_json `deserialize_seq` of `Vec<book::Entry<BookOrder<..>>>` | foundation |
| 0x3fcca40 | 735 | same body as 0x3fc1750 | foundation |
| 0x3fcf3f0 | 711 | serde_json `deserialize_seq` of `Vec<vecseq::Wide>` | foundation |

All windows carry dependency `vendored-crates` (monomorphised serde_json code) and component foundation, as in the
part 7 packet; owners.tsv lists all four as `lead crate:serde_json`.

The same build also reproduces 0x4008df0, 0x402b240, 0x40da1f0 (`UniqueKeyState` readers, 3,286 B each) and 0x4032e70
(`SettledOutcomeHistory` reader, 10,706 B). Another worker's packet (window ids `node115-p07-json2b-*`, from the same
harness build) was landing those extents first, so they are listed under `skip` in [plan.json](plan.json) and not
registered here. The `owners` entry in plan.json (SettledOutcomeHistory to exchange) is therefore unused.

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census
  ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py): called functions are unwind-table starts;
  strings, constants and relocated data compared). Outputs are in [offline.log](offline.log).
* Inferred: the record each reader reads. Labels give the harness type from a v0-mangled build of the same harness whose
  bodies are byte-identical. Harness names are stand-ins from earlier packets, and one body can serve readers of equal
  layout, so a label is a harness name, not a
  proven node name.
* Not checked: LSDA contents, vtable entries. Relocation fields are masked; their values were not produced by a link.
* The rest of part 16 is open. The scratch scan in offline.log (a helper outside the repo that calls the shared
  `candidates` function) found no other part-16 function equal to a body of this build.
  `not_selected` in census.json counts candidates outside scope.tsv or already registered.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-json-second-band
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_vendored_p16_json_second_band_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the output of these steps. No captured code was run.
