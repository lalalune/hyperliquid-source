# RE-002 · serde_json sequence writers over map pairs

Issue #3929, dependency `vendored-crates`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was only read, never executed.

## Result

One generic Rust harness, [harness/src/main.rs](harness/src/main.rs), compiled with the published serde_json
1.0.154, serde 1.0.229 and itoa 1.0.11, gives 48 bodies that equal 158 whole `.text` functions
(294,817 bytes) outside their relocation fields. None of the 158 was registered before. Relocation fields stay zero in
[bodies.bin](bodies.bin), so no window is raw-equal; 280,049 bytes are equal as they stand.

All 158 are `Serializer::collect_seq` of `&mut serde_json::Serializer<&mut Vec<u8>, F>`, with F the pretty or
the compact formatter, over an iterator of pairs.

## Observations

- The argument is a nine-word iterator. Word 0 equal to 2 selects two slices of pairs (a ring buffer); other
  values select a B-tree iterator whose length is in word 8. Each item is written as a two-element array.
- The pair stride and the offset of the second half are read from the code. Stand-in types give that layout.
- 2,594 operands lead to a named library function that the harness also compiles (RawVec growth, itoa, string
  escaping, SerializeTuple). For 2,590 the callee has the compiled code outside relocations too.
- The other 4 are `SerializeTuple::serialize_element::<&f64>` in 0x2579490, 0x257c2a0, 0x46057c0 and 0x5060ef0.
  The callee there differs, so the second half of those pairs is not an f64. Only the caller is matched.
- All 296 panic locations name the file, line and column that the compiled code names in serde_json
  `src/ser.rs`. The target path is `z_vendor/serde_json`.
- Every GOT slot leads to the symbol or to one fixed function per compiled symbol.

## Inferences and limits

- The iterator is written as the repository's `L1Map` (ring while small, B-tree when large). That type and
  its names are inferred. The compiled bytes fix only layout and control flow.
- The element types are layout stand-ins: `H160` is 20 bytes passed to a hex writer, `W<N>` and
  `H<N>` are N words or half words with an out-of-line writer. 444 operands lead to stand-ins or to the
  out-of-line tree step. Their addresses and sizes are recorded, not their identity. Windows name no type.
- `equal_candidates` counts how many harness instances compile to the same code for a target.
- The tree step is kept out of line by an attribute, because the node shares it between many callers.

## Controls and reproduction

[rebuild.py](rebuild.py) refuses flipped bits, starts shifted by one byte and omitted relocations, two destinations for one symbol and one
destination for two symbols. The counts and the result of a second clean build are in [offline.log](offline.log).

```sh
p=research/work-items/RE-002-i3929-json-collect-seq-p10
python3 -B $p/rebuild.py                      # replay
python3 -B $p/rebuild.py --build NEW_DIR      # compile, search and compare with the record
python3 tools/run_tests.py --only tests/test_json_collect_seq_p10_115.py
```

Next: the shapes of this family whose halves are written inline in other ways (NaiveDateTime text, nested
sequences, `Vec` of pairs).
