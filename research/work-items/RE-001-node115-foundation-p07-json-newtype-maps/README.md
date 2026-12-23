# RE-001 #3906 · Partial: second-band JSON readers that need a newtype around their map field

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: why do some second-band JSON readers of foundation part 7 come out of the
[vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md) with the right instructions but a
different stack frame, and can the harness be changed so they match?

## Result

**2 functions, 9,821 bytes are registered here, equal to #115 outside relocation fields** (9,062 bytes raw-equal), each
with an equal unwind record. Bodies in [bodies.bin](bodies.bin), records in [census.json](census.json), all outputs in
[offline.log](offline.log).

| start | bytes | harness record | map field in this harness | owner-table type | registered as |
| --- | ---: | --- | --- | --- | --- |
| 0x4013a70 | 3,933 | Standing | vas: StandingMap | L1VoteStakes (proved) | foundation / vendored-crates |
| 0x4102fb0 | 5,888 | OutcomeDeployerState | sd: SubDeployerMap | DeployerState (lead) | foundation / vendored-crates |

The same build also reproduces 0x40fa5e0, 0x40f74a0 and 0x40b3d90 (newtype fields `keyword_to_value` and
`keyword_to_hint`; offline.log shows the code and unwind checks). Those three were registered meanwhile from source by
RE-005-i3912-json-outcome-readers, so they are already registered and not credited here.

## What changed

[harness/](harness/) is a copy of the p05 harness. Three files differ (the test checks this): five struct fields that
held an `L1Map<K, V>` now hold a derived newtype `struct X(pub L1Map<K, V>)`. Nothing else changed, so the bodies other
packets pinned from the p05 harness are untouched.

Control (offline.log): the unchanged p05 harness gives 3,685 B for 0x40fa5e0, no equal body for 0x40f74a0, 7,568 B with
different stack offsets for 0x40b3d90, 3,945 B for 0x4013a70 and 5,760 B for 0x4102fb0.

## Observed, inferred, unknown

* Observed: with the newtype fields, the five bodies (two registered here) are equal outside relocation fields and pass the shared JSON census
  operand checks; their unwind records are equal.
* Inferred (diagnosis, done with scratch tools that are not part of this packet): in the unchanged build, the result slot of
  `next_value::<L1Map<_, _>>()` is live from before the inlined `parse_object_colon`, so the colon's `ErrorCode` temporary
  (the `peek_error` argument) cannot share a stack slot with the large group. Replaying the optimised IR with the toolchain's
  own `llc` and moving only that slot's `lifetime.start` to the map call gave the #115 body for 0x40fa5e0 and 0x40b3d90. A
  derived newtype gives the map value its own temporary that starts at the call. So in #115 these fields are read through one
  more deserialize layer; a derived newtype is the simplest one that reproduces the bytes. Its name is unknown.
* Not a node claim: harness names (`Standing`, `OutcomeDeployerState`) differ from the owner table (`L1VoteStakes`,
  `DeployerState`), so both windows keep component `foundation`, dependency `vendored-crates` (`census.py --attribute`
  gives the owner component only when the names agree).
* Tried and rejected: `deserialize_with` on the field, `Result::map`/`serde(transparent)` wrappers inside `L1Map`, and
  making `L1Map` itself a newtype for every field. These are recorded in the part-7 worker notes, not as evidence here.
* Unknown: relocation field values (masked, not produced by a link).

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-json-newtype-maps
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_foundation_p07_json_newtype_maps_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No captured code was run.
