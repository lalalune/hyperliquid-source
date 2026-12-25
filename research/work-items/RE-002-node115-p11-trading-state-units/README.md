# RE-002 #11389 · Partial: 1 pretty JSON serialize_field writer of vendored-crates part 11 from the trading-state harness at 3 codegen units

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which still-uncompared functions of vendored-crates part 11 ([scope.tsv](scope.tsv)) does the existing
[trading-state encoders harness](../RE-002-node115-trading-state-encoders/README.md), unchanged, reproduce at a
codegen-unit count its own rebuild does not use? A scratch sweep (2, 3, 4, 6, 8, 12 units, offline.log) found part-11
functions at 2, 3 and 6 units; all but one were registered meanwhile by
[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/) (same harness, same bodies), so this packet builds 3 units only.
The census code is that of the [part 16 second-band packet](../RE-002-node115-vendored-p16-json-second-band/README.md)
(shared RE-010 checks) with this harness as the build and a writer label.

## Result

**1 function, 1,975 bytes, equal to #115 outside relocation fields** (1,777 bytes raw-equal): 0x260cee0..0x260d697, caller 0x2599ec0 in
0x2599c00 (unregistered). The body is `<serde_json::ser::Compound<&mut Vec<u8>, PrettyFormatter> as
SerializeStruct>::serialize_field::<OrderDescription>` (v0 build, [names.tsv](names.tsv)); it inlines the derived
serializer of the harness enum `OrderDescription`; the string data it references (for example
`stopMarket`, `spotDustConversion`, `borrowLendLiquidation`, `trailingStopMarket`) is compared by the census. Window in
`research/byte-windows/vendored-crates-p11-trading-state-units.json`, component foundation, dependency
`vendored-crates`, as the shared census attributes serde_json instances (owners.tsv: lead, crate:serde_json). The
extent was not registered before. No source code and no gate changes.

## Observed, inferred, unknown

* Observed: equal length, equal bytes outside relocation fields, and the operand checks of the shared JSON census
  ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py)). Outputs are in [offline.log](offline.log).
* Inferred: `OrderDescription` is the harness model of the node's order-description enum.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.
* Negative result: the same build also equals 0x25d6fa0 (334 B), a harness first-party impl, rejected by the census
  attribution check and not registered.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p11-trading-state-units
d=$(mktemp -d); bash $p/build.sh $d 3
python3 -B $p/census.py --verify --rebuild $d/x86_64-unknown-linux-gnu/release/deps
python3 -B -m unittest tests/test_vendored_p11_trading_state_units_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the output of these steps. No captured code was run.
