# RE-008 #3928 · JSON readers of the resting-order core record, second reader band

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: [the SpotMeta packet](../RE-008-node115-json-spot-outcome/) left `OrderCore` two bytes too long, with two zero stores in the
other order and one cleanup branch tested differently. Which source form removes both differences? Static comparison of compiler
output only. Nothing captured or compiled was run.

## Result

**4 functions, 16,206 bytes are equal to #115 outside relocation fields** (15,058 bytes raw-equal).

| start | bytes | harness record |
| --- | ---: | --- |
| 0x3fe29b0, 0x4068410 | 7,680 each | `OrderCore`, `Deserializer::deserialize_struct` over a string |
| 0x5155310, 0x5167090 | 423 each | `BTreeMap::from_iter` for an order-id map with a large value |

[build.sh](build.sh) stages the [vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/) with the records of the SpotMeta packet.
[patch.py](patch.py) then splits the order-book records. Two changes are needed together:

* **No type parameter.** The harness had one generic `OrderCore<M: Market>`. Here a macro writes the same record once per market. In a generic
  function the size and price options may need a drop, so MIR gives them drop flags and cleanup blocks although the final types do not
  need them. This moves the zero stores and the cleanup test of the order-builder field. With the generic form neither reader was equal
  at any tested setting.
* **ThinLTO import limit 65.** At the default of 100 another codegen unit imports the drop glue of the optional order-builder, so
  it becomes a hidden symbol. LLVM then no longer turns its pointer argument into values, and a `freeze` stays in front of the test:
  `and al, r; cmp al, 1; jne` instead of `test al, r; je`. At 80 the difference is still there and at 50 other blocks are missing (checked on the low-address twin).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the recorded four-byte relocation fields. Every direct call lands on an unwind-table
  start; strings, constants and the kind of relocated data agree (counts in [census.json](census.json)); one flipped byte per body is
  rejected. A second build in another directory gave the same bodies.
* Observed: a scan of #115 for the two forms of that test next to the constant 0x8000000000000001 finds the `test` form in 139 functions
  and the `freeze` form only in the ten readers of [the buffered vote packet](../RE-005-i3912-buffered-dex-vote-match/).
* Inferred: the two large readers belong to records without type parameters, for example written by a macro. The import limit is a
  build device. A different split into crates has the same effect, and it is not a claim about the options of the node.
* [The pairing packet](../RE-006-json-orders-1ebf600/) assigns 0x3fe29b0 to perpetual and 0x4068410 to spot orders. The two bodies here are
  equal, so this comparison cannot tell them apart; the harness name printed for both is the perpetual one.
* Not equal yet: the price reader they call is 1,638 bytes in the node (0x3f0f350) and 1,701 or 1,657 here.
  [Another packet](../RE-002-i3929-elf-price-readers/) covers the low-address twin of that reader.
* The two map functions are shared between maps of equal layout. Their key and value names are harness names only.
* Not checked: LSDA contents, vtable entries. Relocation values were not produced by a link. No gate changes.

The low-address twins 0x1eb2650 and 0x1f268b0 are also equal in the build without `second`. The serialization lane registered them
[first](../RE-005-node115-serialization-unit-partitions/), so they are not counted here.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, GNU binutils, from the repository root.

```sh
p=research/work-items/RE-008-node115-json-order-core
d=$(mktemp -d); bash $p/build.sh $d/b
python3 -B $p/census.py --verify --rebuild $d/b/second,$d/b/plain
python3 -B -m unittest tests/test_node115_json_order_core.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`census.py --write DIRS` regenerates census.json and bodies.bin, `--register` the window shard, followed by `make catalogue`.
