# RE-009 node 115: typed IndexedArtifact readers from a JSON value (storage-p01, issue 3910)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation` (owner table:
callers first-party; the other decoders of these types are registered under foundation and node-runtime).

## Result

Six complete functions, 1,952 bytes, are equal to node 115 outside relocation fields when the harness is
built with rustc 1.95.0 (see [offline.log](offline.log)):

| Address | Bytes | Function |
| --- | ---: | --- |
| `0x14ffda0` | 280 | `<Indexed<NodeMetadata> as Deserialize>::deserialize::<serde_json::Value>` |
| `0x14ffec0` | 272 | same, `VisorMetadata` |
| `0x14fffd0` | 266 | same, `HotfixMetadata` |
| `0x15000e0` | 263 | same, `PublisherBinaryMetadata` |
| `0x14ff880` | 242 | `Value::deserialize_struct` for the `IndexedArtifactSerde` visitor (name and field list constant-folded) |
| `0x15001f0` | 629 | `IndexedArtifactContentSerde` visitor `visit_enum` on the JSON value enum access |

Calls and GOT loads are bound to registered windows or to records of this packet (readers 9/9, 9/9, 10/10, 9/9;
`deserialize_struct` 6/8, `visit_enum` 11/20);
the unbound destinations are the `IndexedArtifactSerde` `visit_object` at `0x157a6a0` (not registered), the
expected-type table at `0x63fbf50`, the variant jump table at `0x46567c` and two expected-type tables used
by `visit_enum`. rebuilt.bin holds the bodies as compiled; no field was filled from the target.

## Source shape (observations from the target)

- Each typed reader calls `0x14ff880` (the `IndexedArtifactSerde` read from a `Value`), returns its error
  (tag 7), and keeps the content only for one variant tag (2 NodeMetadata, 3 VisorMetadata, 0/1 HotfixMetadata
  via its niche, 6 PublisherBinaryMetadata). Any other variant gives serde_json `Error::custom` with the text
  "invalid content" (15-byte literal at `0x465900`), and the content is dropped after the error is built (inline
  NodeArtifact drop, tag 5). No reader for NodeArtifact was found next to these four.
- Each reader has a single caller (0x15860db, 0x1586a91, 0x1587461, 0x1587e16), in functions of another
  codegen unit; the readers keep the return pointer in rax.

## Inference

The readers are `impl Deserialize` bodies for a typed artifact wrapper of the form

```rust
let IndexedArtifactSerde { hyperliquid_index, c } = IndexedArtifactSerde::deserialize(d)?;
match c {
    IndexedArtifactContentSerde::NodeMetadata(m) => Ok(Indexed { index: hyperliquid_index, content: m }),
    _ => Err(de::Error::custom("invalid content")),
}
```

The real name of the typed wrapper is not recovered; `Indexed<T>` is a stand-in. The type definitions are those of
the RE-008 `alt-state-type-decoders` harness `artifacts/l`, copied here unchanged apart from the readers.

## Build devices (not claims about the node)

- `node_artifacts` is built with 6 codegen units. rustc then merges the root volatile unit (the readers,
  `visit_enum`) with the unit holding the `serde_json::Value` deserializer instances, which is what lets LLVM
  drop the constant name/field arguments of `deserialize_struct` as node 115 does. 4 and 16 units do not
  (control rows below; `-Zprint-mono-items` was used once, outside the recipe, to find the count).
- Each harness caller calls its reader directly and once through a function pointer, which keeps the reader out of
  line and keeps `mov rax, rbx` before `ret`; in the node each reader has one caller in another unit.

## Negative controls (`controls.py`)

| Control | Result |
| --- | --- |
| unmodified | all six equal |
| codegen-units 16 | readers 305/297/291/288 B, `deserialize_struct` 245 B (constant arguments passed), `visit_enum` 1045 B; none equal |
| codegen-units 4 | same as 16 |
| no function pointer | readers 3 B shorter each (no rax return); `0x14ff880` and `0x15001f0` still equal |

## Replay

```sh
p=research/work-items/RE-009-node115-indexed-artifact-typed
python3 $p/match.py --verify
$p/build.sh OUT
python3 $p/match.py --object OUT/x86_64-unknown-linux-gnu/release/deps
python3 $p/controls.py SCRATCH
python3 tools/run_tests.py --only tests/test_indexed_artifact_typed_115.py
```

Static analysis only: the capture is never executed. Exception tables are not compared here. No gate changes. MIT.
