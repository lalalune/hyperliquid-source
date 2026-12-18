# RE-001 node #115: other functions of the serde_json SeqMap harness build (#3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only.

## Result

The harness of `RE-001-node115-foundation-seqmap-json-visitors` (one build, 16 codegen units; `build.sh` here calls
the script of that packet) also yields 128 complete `.eh_frame` functions that had no registered window at census
time: 172,717 bytes, 161,180 raw-equal before relocation. Selection, operand checks and attribution are those of
`RE-010-alt-trading-state-json-decoders/census.py` run with `--packet` on this directory, unchanged
(objects of the library crate and of serde_json; every byte outside a relocation field equal; every relocated
operand resolves to a consistent target).

| Group | Windows | Bytes | Tag |
|---|---:|---:|---|
| L1Map `Rows::visit_seq`/`visit_map` readers (duplicate-key text referenced) | 37 | 35,591 | foundation, first-party |
| rmp_serde `any_inner`, serde_json `deserialize_struct/seq`, `next_element_seed`, indexmap `insert_full`, tuple and ``reeSet` visitors | 30 | 93,907 | foundation, dependency vendored-crates |
| ``reeMap` bulk build (`bulk_push`, `DedupSortedIter`), `Vec` and `IntoIter` drops | 22 | 28,515 | foundation, dependency rust-alloc |
| `drop_in_place` of `SeqMap`, `Result<SeqMap, _>`, `ValueState` and other record types | 39 | 14,704 | foundation, dependency rust-core |

Only the 37 L1Map readers are first-party credit. Most of these functions were allocated to other part lists
(foundation-p04 35.6 KB, vendored-crates and rust-alloc/rust-core lists); they are registered here because this build
proves them, under the component and dependency the census assigns.

* Observation: the dependency bodies are monomorphic instances over the harness record types; their type names are
  stand-ins of the library and fix layout, not original identifiers.
* 18 candidate extents failed the operand or attribution check and are not registered.

## Reproduction

```sh
bash research/work-items/RE-001-node115-foundation-json-harness-neighbours/build.sh OUT
python3 research/work-items/RE-010-alt-trading-state-json-decoders/census.py --packet research/work-items/RE-001-node115-foundation-json-harness-neighbours --verify --rebuild OUT/objects
python3 -m unittest tests.test_foundation_json_harness_neighbours_115
```

`offline.log` is shared with the visitor packet: two identical clean builds, census, verify and `overlaps.py`.
