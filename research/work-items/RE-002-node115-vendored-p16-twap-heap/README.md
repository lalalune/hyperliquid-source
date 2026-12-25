# RE-002 #11389 · Partial: the TWAP running-heap reader 0x3fc4660 is a BinaryHeap of Reverse keys

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: why does the vendored-p05 JSON harness (feature `second`) give a body of the right length but not the right
bytes for 0x3fc4660 (864 B, vendored-crates part 16, [scope.tsv](scope.tsv))?

## Result

**0x3fc4660, 864 bytes, is equal to #115 outside relocation fields** (763 bytes raw-equal) once the TWAP tracker's
`running_heap` is a `BinaryHeap<Reverse<TwapHeapKey>>` instead of `BinaryHeap<TwapHeapKey>`. The harness here is a copy
of the [p05 harness](../RE-001-node115-vendored-p05-json-access/README.md) with that one line changed
([harness.diff](harness.diff)); [build.sh](build.sh) builds it with feature `second`. The body is in
[bodies.bin](bodies.bin), the record in [census.json](census.json), the window in
`research/byte-windows/vendored-crates-p16-twap-heap.json` (component foundation, dependency vendored-crates: monomorphised
serde_json `deserialize_seq` with serde's `BinaryHeap` visitor inlined; owners.tsv: `lead crate:serde_json`).
v0 harness symbol ([names.tsv](names.tsv)): `deserialize_seq::<BinaryHeap<_>::SeqVisitor<Reverse<TwapHeapKey>>>`.

## Observed, inferred, unknown

* Observed (`controls.py diff`): with the unchanged p05 harness the nearest body has the same 864 bytes and the same mnemonics, and differs in
  16 bytes outside relocation fields: the two stack slots of the pushed element and its parent are swapped
  (`lea rbx,[rsp+0x7c]` / `lea r14,[rsp+0x44]` and the 28-byte `movups` copies), as when the operands of the
  sift-up comparison are exchanged. With `Reverse` all bytes outside relocation fields agree, and the shared operand checks
  pass ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py)). Outputs: [offline.log](offline.log).
* Observed: the change keeps every body of the p05 feature-second build that the
  [p07 second-band](../RE-001-node115-foundation-p07-json-second-band/README.md) and
  [p16 second-band](../RE-002-node115-vendored-p16-json-second-band/README.md) packets register (17 of 17 and 4 of 4);
  it changes 2 bodies and adds 3 (`controls.py bodies`). Within scope.tsv the census selects only 0x3fc4660.
* Observed: 0x3fc4660 is called from the registered struct readers 0x4055440 and 0x40cf020 (RE-010 trading-state
  decoders, two call sites each), which call the heap reader out of line, so their bodies do not show the element type.
* Inferred: #115 keeps the running TWAP slices in a min-heap (`Reverse`), so the earliest next-slice time is popped
  first. Field names and the key layout are stand-ins from earlier packets.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-twap-heap
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_vendored_p16_twap_heap_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
