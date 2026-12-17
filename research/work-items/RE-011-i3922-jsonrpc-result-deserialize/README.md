## RE-011 i3922: JsonRpcResult deserializer (evm-rpc, node 115)

Refs 3922. Clean-room, MIT. No Hyperliquid binary is executed. The harness is first-party Rust.

### Result

Six node 115 .eh_frame FDEs, **3,350 B**, match a rustc 1.95.0 ThinLTO rebuild,
relocation-qualified: 3,102 raw-equal bytes, 67 relocations (268 B), no non-relocation
differences. `verify.py --rebuild` reproduces all six bodies byte-identically from `harness/`.

| window | size | raw-equal | function | callers |
| --- | ---: | ---: | --- | --- |
| 0x1751380..0x17514d6 | 342 | 298 | `JsonRpcResult::deserialize` through `#[serde(flatten)]` | 0x17074ee |
| 0x16fdba0..0x16fdf82 | 994 | 941 | `ContentRefDeserializer::deserialize_any` with the visitor of the `Result` variant | 0x175140e |
| 0x16fdf90..0x16fe4d2 | 1346 | 1276 | `ContentRefDeserializer::deserialize_any` with the visitor of the `Error` variant | 0x1751436 |
| 0x1703d20..0x1703de4 | 196 | 172 | `drop_in_place::<Result<JsonRpcResult, serde_json::Error>>`, second copy | 0x1707725, 0x170775d |
| 0x17048c0..0x17048f7 | 55 | 47 | `drop_in_place::<JsonRpcError>` | 0x16fe4bf, 0x16ff30f, 0x16ff321, 0x1700d5f |
| 0x17044a0..0x1704641 | 417 | 368 | `drop_in_place::<serde_json::Value>`, copy in this CGU | 0x16fe493, 0x1700d4b, 0x1707602, 0x16feedf, 0x16ff377; tail jmps 0x1703a83, 0x1703da4, 0x17048f2 |

The first copy of the Result drop, 0x174d1d0, is already registered by
`RE-011-i3922-jsonrpc-result-drop`. It is not credited again here. 0x17044a0 was appended as the sixth
record after the dependency pins moved to indexmap 2.10.0, hashbrown 0.15.2 and allocator-api2 0.2.18.
That packet shows these pins reproduce the Value drop. The first five bodies and their `bodies.bin`
offsets are unchanged. All callers of 0x17044a0 lie in this CGU span, 0x16fd260..0x17077b2.

### Identity evidence, and its limits

* **Enum name.** 0x1751380 calls 0x16fdba0, then 0x16fdf90, and drops each failed attempt.
  It then passes `data did not match any variant of untagged enum JsonRpcResult` (0x480c41).
  The self-test checks that string and its length.
* **Flatten.** 0x1751380 reads 64-byte entries, i.e. `Option<(Content, Content)>`, which is the
  `FlatMapDeserializer` that serde uses for a `#[serde(flatten)]` field. The `no_flatten`
  variant, which deserializes `JsonRpcResult` directly, gives 306 B instead of 342 B.
* **Field names.** 0x16fe920, the `JsonRpcError` field visitor, compares keys inline against
  `code` (0x16feb15), `data` (0x16feb21) and the 7-byte `message`. The self-test checks the
  first two compares. So `JsonRpcError` has fields `code`, `message` and `data`.
* **Not proven.**
  * The outer struct is a placeholder. Its fields `jsonrpc` and `id` are not claims, and the
    `outer_id_value` variant swaps them for `id: serde_json::Value` with all five windows
    unchanged. The outer visitor 0x1707010 and its `serde_json::from_str` caller 0x1700bd0 are
    not matched.
  * The type of `code` is not proven: the `code_i32` variant also matches all six.
  * The `result` payload is `B256` in the harness. Its field visitor 0x16fd8b0 also rebuilds
    relocation-qualified, but it is already registered as
    `node115-w4-thinlto-vendored-crates-16fd8b0`, so it is not credited. Its match is consistent
    with `FixedBytes<32>` but does not by itself prove the type, since its callees are
    relocation-masked.

### Variants (offline.log)

| variant | change | result |
| --- | --- | --- |
| `final` | the committed harness | all six qualified |
| `outer_id_value` | placeholder outer fields replaced | all six qualified |
| `no_flatten` | no `#[serde(flatten)]` | 0x1751380 306 B != 342 B, other five qualified |
| `code_i32` | `code: i32` | all six qualified |

### Rebuilt but not claimed

The final build also gives relocation-qualified bodies for three more FDEs, which this packet
does not register:

| FDE | size | function | why not claimed |
| --- | ---: | --- | --- |
| 0x16fd260 | 1607 B | `ContentRefDeserializer::deserialize_any` with serde_json `ValueVisitor` | dependency generic; callers outside this cluster, such as 0x16b52b9 |
| 0x1700d90 | 365 B | `serde_json::from_str::<Value>` | dependency generic; callers 0x16b4ada and 0x16b5205 |
| 0x16fd8b0 | 740 B | B256 field visitor | already registered |

### Files

* `harness/` holds Cargo.toml, Cargo.lock and src/main.rs, with the same pins as
  `RE-011-i3922-jsonrpc-result-drop` and package name `h1751380`: serde 1.0.229, serde_json 1.0.154,
  indexmap 2.10.0, hashbrown 0.15.2, allocator-api2 0.2.18 and alloy-primitives 1.6.1.
* `verify.py` modes:
  * default: a self-test of the binary SHA, body SHAs, relocation qualification, callers, the
    message string, the field compares, a flipped-byte negative and an unmasked negative;
  * `--rebuild`: rebuild and byte-compare;
  * `--write`: regenerate records.json and bodies.bin.
* `variants.py` runs the variants and the unclaimed report.
* `records.json`, `bodies.bin`, `offline.log` with the raw commands and outputs behind every
  number above, and `MANIFEST.sha256`.
