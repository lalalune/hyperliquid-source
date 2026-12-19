# RE-008 node-runtime artifact types: serde_json object decoders (partial)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

`types.tsv` lists the 11 #115 functions that decode a JSON object (`serde_json::Map::deserialize_any` over `String`
keys and `Value` values, with the derived visitor's `visit_map` inlined) of seven node-runtime artifact types. Their
callers are the `Value::deserialize_struct` functions at 0x14ff280..0x14ff880. RE-008-alt-state-type-decoders matched
the array decoders of the same types; this packet rebuilds the object decoders.

## Result

| Type | #115 functions | Matched windows | Bytes |
| --- | --- | ---: | ---: |
| `PublisherBinaryMetadata` | 0x1579f10, 0x4e25b00 | 2 of 2 | 3,870 |
| `HotfixArgs` | 0x157af30 | 1 of 1 | 4,074 |
| `VisorMetadata` | 0x1578dc0, 0x4e28680 | 0 of 2 | |
| `NodeMetadata` | 0x1578650, 0x4e296b0 | 0 of 2 | |
| `HotfixMetadata` | 0x15794e0, 0x4e26290 | 0 of 2 | |
| `IndexedArtifactSerde` | 0x157a6a0 | 0 of 1 | |
| `NodeArtifact` | 0x157bf20 | 0 of 1 | |
| **Total** | | **3** | **7,944 (7,260 raw-equal)** |

`offline.log` has the raw output of every command (build, census, verify). Each window is one complete `.eh_frame`
range of #115 and has the length of the rebuilt function. Outside relocated fields every byte is equal; relocated
fields are checked by what they refer to and are not counted as raw-equal unless equal. A window is kept only when the
rebuilt symbol names the listed type and the target refers to a string naming it.

## Observations

- Field names. Object decoders name every field in their duplicate-field and missing-field errors, as a pointer into a
  pooled string and a length. These give the names that the array decoders could not prove:
  - `HotfixArgs`: `i, sh, eh, rc, sl, el, nf`. The pool reads `ishehrcslelnf`, and the lengths are 1 for `i` and
    2 for `nf`. RE-008-alt-state-type-decoders split the same pool as `is, he, hr, cs, le, ln, f`; with those
    names this decoder differs from #115 in four length immediates, and with the names here it is byte-equal.
  - `VisorMetadata { bh }`, `PublisherBinaryMetadata { n, bh }` and `HotfixMetadata { hv, bh, ha }`: the
    decoders refer to `bh` with length 2. The other packet has `h`, `h` and the 4-letter name it chose.
  - `NodeMetadata { hv, bh }` and `NodeArtifact { vts, hf, oqf }` agree with the other packet.
- The hash field goes through the `impl-serde` 0.4.0 `deserialize_check_len` visitor in #115 (0x14ff000 calls
  0x15121b0). The harness uses its own `HexBytes` visitor; that helper is out of line (189 bytes in both).
- Codegen-unit placement. #115 inlines `MapDeserializer::next_key_seed` into `deserialize_any` and keeps one key
  loop. In the unmodified harness, `next_key_seed` and `deserialize_any` start in different codegen units (rustc
  initial units 0 and 3, sizes 6,025 and 3,554). `next_key_seed` then stays out of line and jump threading splits
  the loop in two (NodeMetadata 1,708 bytes against 1,894). RE-012-node115-tcp-write-polls/cgusim.py predicted that
  15 filler modules of 6,151 MIR statements each make unit 0 the 16th largest, so rustc merges unit 3 into it while
  `deserialize_struct` stays in another unit. The `fillN` modules in `harness/artifacts/l/src/lib.rs` are that
  build device. They do not claim that #115 contains such code. With them `next_key_seed` is inlined, and five of
  the eleven sizes equal #115.

## Unknowns and next steps

- VisorMetadata, IndexedArtifactSerde and NodeArtifact have the #115 length. Their bytes differ in the order of two
  instructions after the hash-table free in the prologue (`lea r13, [rsp+0x78]` comes before `imul` in the rebuild
  and after it in #115).
- NodeMetadata is 1,906 bytes against 1,894, and HotfixMetadata 2,599 against 2,600.
- 0x157d160 (4,967), 0x157e4d0 (2,717) and 0x157ef70 (23,580) are object decoders of the same family whose types this
  harness does not define (0x157ef70 refers to `SignedIndexedUpload`).
