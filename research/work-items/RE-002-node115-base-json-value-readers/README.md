# serde_json `Value` readers and artifact object decoders of the base crate (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Issues #3906 and #11389.

## Result

`harness/` is one cargo workspace (rustc 1.95.0, opt-level 3, thin LTO, overflow checks, jemalloc) built with four settings
of its feature list and codegen units (`targets.json`). `verify.py` finds 14 #115 functions, 32,144 bytes, equal outside
their relocation fields, and binds the destination of every field. `--two-builds` gives the same named functions twice.

| Start | Bytes | Function | Build |
| --- | ---: | --- | --- |
| 0x157d160 | 4,967 | `Value::deserialize::<&mut Deserializer<StrRead>>` | value |
| 0x15714a0 | 3,820 | `ContentRefDeserializer<serde_json::Error>::deserialize_any::<ValueVisitor>` | value |
| 0x1591720, 0x17061f0 | 2 x 3,615 | `Deserializer<StrRead>::deserialize_any::<ContentVisitor>` | value |
| 0x157e4d0 | 2,717 | `ValueVisitor::visit_map::<&mut MapRefDeserializer<rmp_serde Error>>` | value |
| 0x1572390 | 2,216 | `ContentRefDeserializer<rmp_serde Error>::deserialize_any::<ValueVisitor>` | value |
| 0x157bf20 | 3,220 | `Map::deserialize_any::<NodeArtifact visitor>` | objects |
| 0x157a6a0 | 2,190 | `Map::deserialize_any::<IndexedArtifactSerde visitor>` | objects |
| 0x4e28be0 | 2,754 | `Map::deserialize_any::<NodeArtifact visitor>`, second crate's copy | arrays |
| 0x4e249e0 | 1,012 | `value::de::visit_array::<NodeArtifact visitor>` | arrays |
| 0x15e8fd0 | 774 | `FlatMapDeserializer<rmp_serde Error>::deserialize_map` | arrays |
| 0x4e253d0 | 528 | `value::de::visit_array::<IndexedArtifactSerde visitor>` | arrays |
| 0x23243d0 | 427 | `Vec<T>::drop` over JSON object entries | drops |
| 0x2314c40 | 289 | `drop_in_place::<indexmap::Bucket<String, Value>>` | drops |

Registered here: only 0x157d160. The other 13 extents were registered by other packets on main (`dep-json-content-value`,
`harness-units`, `harness-units-c`, `harness-rematch-06`, `re-008-node115-artifact-map-readers`,
`re-008-i3916-indexed-node-metadata-units`, `dep-rust-core-p03`) while this packet waited, so it is a second,
independent rebuild of them and claims no coverage for them.

This answers the question left by [RE-002-json-value-features](../RE-002-json-value-features/README.md) (can the
4,967-byte recursive callee be rebuilt?) and closes 0x157a6a0 and 0x157bf20 of
[RE-008-node115-artifact-map-decoders](../RE-008-node115-artifact-map-decoders/README.md).

## Observed

- 0x157d160 calls itself at +0x1cf and +0xbe4, `has_next_element` and `has_next_key` helpers, `insert_full` (0x1570d50) and
  `from_str::<Value>` (0x15768d0) behind a compare with `$serde_json::private::RawValue`.
- 0x15714a0 is reached only from 0x15e8df0 (FlatMap over the JSON content) and itself; 0x15e8fd0 only from the MessagePack
  `ApiSecrets` reader 0x14a1ed0; 0x1572390 calls 0x157e4d0.
- The hash-table free tests the size for zero before `sdallocx`. That test comes from `allocator-api2`'s `Global`.
- `LocalKey::with` for the `RandomState` keys (0x15d39e0) is called out of line at the first `Map::new()` in 0x157d160 and
  0x15714a0 and inlined at the second one.
- "struct NodeArtifact with 3 elements" and "struct IndexedArtifactSerde with 2 elements" are referenced by the array decoders.

## What the bytes depend on (controls)

Each row is a rebuild of the same sources with one change; 0x157d160 is 4,967 bytes in #115.

| Change | Result |
| --- | --- |
| indexmap 2.15.0 / hashbrown 0.17.2 instead of 2.7.1 / 0.15.2 (3 units) | 4,871 bytes, 0x1570d50 not equal |
| hashbrown without `allocator-api2` | 0x157e4d0 has the length, 2,408 of 2,477 bytes equal |
| no other hash maps, readers or artifact types in the crate | 5,171 bytes (1 unit), 2,782 (2 or 3), 5,251 (4) |
| all company features, no fillers, 3 units | 5,031 bytes: `LocalKey::with` inlined twice |
| `bh: Hash` instead of `Hash32` in the three metadata types | none of their object decoders improves |

`verify.py` also flips a bit in every byte of every body: only relocation fields may differ.

## Build devices

`harness/src/company.rs` adds callers and filler functions. They only steer which codegen unit an instance lands in and
whether a shared helper stays out of line. They are no claim about code in #115. `api_secrets.rs` and `gc/` come from
RE-002-i3929-p01-api-secrets-readers, `artifacts.rs` from RE-008-node115-artifact-map-decoders.

## Not claimed

- No single setting reproduces all 14 functions, so the real crate layout and unit count are not established.
- Callees on the `identified_callees` list are bound by the label of their registered window and the symbol in the harness,
  not by equal bodies. 0x1538720, 0x4df4ca0 (drops of `Value`), 0x22fb7c0, 0x5959ee0 and 0x4e4e020 (drops of a JSON object's
  index map) carry other or no type names in the registry; here they are identified by use and by their callees.
- Vtable method slots are not compared. serde_json 1.0.152 and 1.0.151 are not distinguished.
- Still unequal, same length: 0x1578650 and 0x4e296b0 (`NodeMetadata`, 5 bytes), 0x15794e0 and 0x4e26290 (`HotfixMetadata`,
  5 bytes), 0x1578dc0 and 0x4e28680 (`VisorMetadata`, 25 bytes), 0x4e26cc0 (`IndexedArtifactSerde`, 11 bytes). The first four
  differ in one branch: `test byte, 1` / `je` in #115 against `cmp byte, 1` / `jne`.

## Replay

```sh
python3 -B research/work-items/RE-002-node115-base-json-value-readers/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_base_json_value_readers_115.py
```
