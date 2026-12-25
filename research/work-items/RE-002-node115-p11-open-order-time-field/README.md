# RE-002 · p11: time-field JSON writer of the open order (0x260d6a0)

Target: Linux x86-64 node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

**1 function, 307 bytes, equal to node 115 outside the masked relocation fields (267 bytes raw-equal).** It was not registered before.

| start | bytes | compiled symbol |
| --- | ---: | --- |
| 0x260d6a0 | 307 | `<serde_json::ser::Compound<&mut Vec<u8>, PrettyFormatter> as SerializeStruct>::serialize_field::<Millis>` |

It is the `timestamp` field of the open order record writer 0x25dd560 (registered by
[RE-008-node115-open-order-json-writers](../RE-008-node115-open-order-json-writers/README.md)): the key is constant-propagated and the
`u64` is written with an out-of-line itoa copy. That packet's census already found the equal body and left it out because 0x260d6a0
is on the vendored-crates part list p11; this packet registers it and nothing else.

## Method

No new source. [build.sh](build.sh) builds the RE-008 harness (independently written, MIT; `Millis` is a derived `u64` newtype in
`harness/src/types.rs`) with rustc 1.95.0, offline and locked, 3 codegen units ([builds.tsv](builds.tsv)).
[census.py](census.py) reuses the RE-008 census (equal length, equal bytes outside relocation fields, operand checks: called functions
are unwind-table starts, constants and relocated data compared) and keeps only the `Millis` instance.

Attribution: a generic instance of the published serde_json 1.0.154 writer, so `foundation` with dependency `vendored-crates`; no
first-party credit.

## Observed, inferred, unknown

* Observed: equal length and bytes outside the masked relocation fields; two clean builds in different directories give the same body
  ([offline.log](offline.log)).
* Inferred: the field type is a `u64` newtype written as an integer; the name `Millis` is ours.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-002-node115-p11-open-order-time-field
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_p11_open_order_time_field.py
```

Static analysis only; the captured node was never executed.
