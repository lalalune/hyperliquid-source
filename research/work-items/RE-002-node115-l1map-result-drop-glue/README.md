# RE-002: node 115 drop glue of L1Map results and string-prefixed maps (#3929)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in the `summary` and `records` of [windows.json](windows.json).

## Question

Which field layouts do the uncompared `drop_in_place` functions around 0x3000000 and their copies have, and does
rustc 1.95.0 produce the same code for them?

## Observations

- 160 complete FDEs (36,785 bytes) equal a compiled `drop_in_place` body in every byte outside the four-byte
  relocation fields. 33,105 bytes are raw-equal before any placement. The windows use 68 distinct compiled bodies,
  so many are copies of one body with other callees.
- The main shapes are `Result<L1Map<K, V>, rmp_serde Error>`, the same with words before or after the map,
  `(String, L1Map<K, V>)`, a bare `L1Map` and a few `serde_json` results.
- References, checked per field by `match.py`: 345 go to the registered allocator function, 86 to the PLT
  import of the same name, 124 to a jump table whose entries all select the same offsets as in the compiled table,
  302 to a registered callee of the same family. That last group includes every `drop_in_place::<std::io::Error>`,
  `panic_in_cleanup` and `IntoIter::dying_next`. For `dying_next` the freed node sizes must also equal those of
  the compiled callee, which constrains the sizes of `K` and `V` together.
- Row width alone is not enough: maps with equal rows but another `K`/`V` split give the same drop body. The node
  layout of the called `dying_next` gives the split. For the callee of `0x3014880` the parent pointer at 0x790 and the
  index at 0x7f0 mean an 8-byte key and a 176-byte value. The last loop of
  `harness/spec.py` holds the eleven pairs read this way.
- 163 fields call a row, map or ring drop that this packet does not compare: 79 destinations have no window and
  84 have a window whose label names other types or no type.

## Method

`harness/gen.py` writes `main.rs` from the type list in `harness/spec.py`. `L1` is the two-variant
`VecDeque`/`BTreeMap` enum of earlier packets. `[u64; n]` stands for a payload without drop glue. `Droppable<[u64; n]>`
(`O<n, w>` in the harness) is a row with a destructor that calls an opaque function `w` times. Whether #115 keeps
the ring drop, the slice drop, `BTreeMap::drop` or `IntoIter::drop` out of line depends on how large the real row
destructor is. `w` and the address-taken iterators select between those cases. The address of
`drop_in_place::<std::io::Error>` is taken so that LLVM keeps its pointer argument, as in #115.

`match.py --match` compares each uncompared FDE of 40 bytes or more with every compiled body of its length and
refuses a body when an import, the allocator, a jump table, the `io::Error` drop or a node size disagrees. None was refused.

## Inference and limits

- The types are layout stand-ins. Offsets, row sizes and the error type are established. Names, owners and the
  payload types of droppable rows are not. `agreeing_types` in `windows.json` counts the type names with the same code.
- `Droppable` rows have another destructor than #115, so the row drops themselves are not matched here.
- Relocation fields are masked and no linked image is claimed.
- The windows are compiler-generated and tagged `rust-core`. `foundation` is the research allocation, not first-party
  credit. No gate changes.

## Reproduce

```sh
python3 research/work-items/RE-002-node115-l1map-result-drop-glue/match.py --build --match --check
python3 tools/run_tests.py --only test_l1map_result_drop_glue_115.py
```

Next: pairs of maps, `IndexMap` structs with the vendored hashbrown table, and the struct drops above 1 KB.
