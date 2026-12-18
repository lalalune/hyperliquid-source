# RE-002: node 115 drop glue of map pairs and string-keyed map results (#3929)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in the `summary` and `records` of [windows.json](windows.json).

## Question

The first RE-002 packet (`RE-002-node115-l1map-result-drop-glue`) left two shapes in the 0x3000000 range open:
drops of a tuple of two L1Maps, and map results whose key or value is a `String` or `Vec`. Which field layouts do
these functions have, and does rustc 1.95.0 produce the same code for them?

## Observations

- 22 complete FDEs (9,908 bytes) equal a compiled `drop_in_place` body in every byte outside the four-byte
  relocation fields. 9,317 bytes are raw-equal before any placement. The windows use 8 distinct compiled bodies.
- Eight 276-byte windows drop `(L1Map<[u64; 4], [u64; 9]>, L1Map<[u8; 20], [u64; 9]>)`: two maps with 72-byte values
  and keys of 32 and 20 bytes. Their `dying_next` callees free nodes of the sizes this split gives.
- Fourteen windows drop a map with a `String` or `Vec` field: `Result<L1Map<String, V>, rmp_serde Error>` for
  `V` of 1, 4, 8 and 20 bytes, `L1Map<[u8; 20], String>`, `L1Map<u64, Vec<u64>>`, and maps after one or two
  leading words.
- References, checked per field by `match.py`: 72 go to the registered allocator function, 8 to the PLT import
  of the same name, 10 to a jump table whose entries all select the same offsets as in the compiled table, and 62
  to a registered callee of the same family (`io::Error` drop, `panic_in_cleanup`, `IntoIter::dying_next` with equal
  freed node sizes).
- 8 fields call a function whose window has a label that names other types. That callee is not compared.

## Method

`harness/gen.py` writes `main.rs` from a spec. Each spec in `harness/specs` is built as its own crate, because
putting all types into one crate changes what LLVM inlines. `pairs.py` holds the map pairs. The second key is the
newtype `K20([u8; 20])` so that the two maps get separate drop and iterator instances. #115 calls two `dying_next` functions with different node sizes here. Labels print it
as `[u8; 20]`. `string_maps.py` holds maps with `String`, `Vec` and tuple fields, each in the wrappers seen in the
first packet. As there, the addresses of `drop_in_place::<std::io::Error>` and `IntoIter::next` are taken so that
LLVM keeps the same functions out of line as #115.

`match.py --match` compares each uncompared FDE of 40 bytes or more with every compiled body of its length and
refuses a body when an import, the allocator, a jump table, the `io::Error` drop or a node size disagrees. None was
refused. Extents already registered by other packets are skipped.

## Inference and limits

- The types are layout stand-ins. Offsets, row sizes and the error type are established. Names, owners and the
  meaning of the payload words are not. `[u64; n]` stands for any payload without drop glue of that size.
- Relocation fields are masked and no linked image is claimed.
- The windows are compiler-generated and tagged `rust-core`. `foundation` is the research allocation, not first-party
  credit. No gate changes.

## Reproduce

```sh
DROPGLUE_OUT=$(mktemp -d)/out python3 research/work-items/RE-002-node115-map-pair-string-key-drop-glue/match.py --build --match --check
python3 tools/run_tests.py --only test_map_pair_string_key_drop_glue_115.py
```

Next: `Option<(L1Map, L1Map)>` with the tuple drop inlined (0x2c94910), a 128-byte prefix before two maps
(0x3029240), and `IndexMap` structs with the vendored hashbrown table.
