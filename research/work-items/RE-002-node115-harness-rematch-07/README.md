# RE-002 #11389 · Committed harnesses compared with all of node #115 `.text`, batch 07

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`. Part of #11389.

**Result.** 22 complete functions, 21,541 bytes, 19,752 of them raw-equal. 20 were uncompared. 2 replace a partly equal
candidate, which stays as `prior_candidate`. They come from 20 distinct bodies, of which 18 are new here; the others are read from the
packet that already stores them. [sweep.tsv](sweep.tsv) lists 964 builds (86 with a build error) not listed by earlier batches, with the
selected windows of each. Codegen-unit setting of the chosen bodies: 4: 8 windows, 10,335 bytes, 2: 6 windows, 3,276 bytes, 16: 2 windows, 2,570 bytes, 8: 1 windows, 1,859 bytes, 12: 3 windows, 1,781 bytes, 5: 2 windows, 1,720 bytes.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 13 | 14,994 | 13,720 |
| `foundation` (first-party) | 7 | 4,619 | 4,264 |
| `action-wire` (first-party) | 1 | 1,859 | 1,707 |
| `rust-core` | 1 | 69 | 61 |

Largest different functions:

- `0x1e59890`, 2,603 bytes: `<&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserialize_struct, type not identified`
- `0x3f95240`, 1,975 bytes: `<serde_json::de::VariantAccess<R> as serde_core::de::VariantAccess>::struct_variant, type not identified`
- `0x3bfe5b0`, 1,859 bytes: `node115_alt_trading_action_deserialize::unvalidated::_::<impl serde_core::de::Deserialize for node115_alt_trading_action_deserialize::unvalidated::UnvalidatedMap<K, V>>::deserialize, type name not confirmed`
- `0x4173ec0`, 1,359 bytes: `<&mut rmp_serde::encode::Serializer<W, C> as serde_core::ser::Serializer>::collect_seq`
- `0x1dc08c0`, 1,285 bytes: `<serde_json::de::SeqAccess<R> as serde_core::de::SeqAccess>::next_element_seed`
- `0x5451df0`, 1,234 bytes: `rayon_core::join::join_context::_{{closure}}`
- `0x59807c0`, 1,102 bytes: `<<alt_state_decode::L1Map<K, V> as serde_core::de::Deserialize>::deserialize::Rows<K, V> as serde_core::de::Visitor>::visit_map, type name not confirmed`
- `0x4edf3a0`, 963 bytes: `<hl_node115_alt_dupkey_crate_b::vn::MapVisitor<K, V, S> as serde_core::de::Visitor>::visit_seq, type name not confirmed`

Method, scripts and reference rules are those of [batch 01](../RE-002-node115-harness-rematch-01/README.md). This batch rescans every stored build result
of the sweep (all committed harnesses at 16 codegen units, the productive ones also at 1, 2, 4, 5, 8, 12 and 32) against the functions that main leaves
uncompared or partly equal today.

## What a label claims

Of 478 references, 360 refer to the same thing in the node, 82 to another instance of the same function, 6 to
something else, and 30 are not settled. Each record keeps them in `references` with the node address. The rules of batch 01 apply: drop glue
names its type only if every reference agrees, harness types are stand-ins, and exception tables are not compared. No gate changes.

Not registered, by reason: not generic and a reference names something else (2), owner of the harness function unknown (2).

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-07
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
```

Output: [offline.log](offline.log).
