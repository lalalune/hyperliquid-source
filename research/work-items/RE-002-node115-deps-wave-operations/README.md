# RE-002 #3929 · Serde decoders of nested operations in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`, and
`rust-alloc` for 22 collection functions. This continues
`RE-002-node115-deps-wave-content`. Question: which unregistered content
decoders belong to the nested deployment, vote, validator and outcome
operations, and what shape do those operations have?

## Evidence

The 469 largest open decoders name no struct. They are
`VariantDeserializer::struct_variant` for enums nested in an action. Their
"missing field" texts give field names, and the helper each field calls gives
its type. Read from the target and confirmed by matching code:

- Nested argument structs ignore unknown fields; action payloads reject them.
- `UnvalidatedOutcomeNameAndDescription` is a tuple struct of two strings, and
  side names are a newtype over an array of two.
- `SetSubDeployerInput` is generic: two instances share one field visitor.
- Margin table ids and leverage wrap non-zero 32-bit integers.
- `EthEventId` accepts the aliases `block_number`, `tx_index`, `event_type`,
  `event_index` and `tx_hash`.

Read from the target without a complete match: orders, triggers and TWAPs
pass through `*Serde` structs to a fallible conversion outside the decoder
(tag `0x1a2` means success). Of these only `TriggerWireSerde` itself matches.
The maximum leverage of a margin tier is a non-zero byte.

Field lists start from `src/action-wire` and
`src/node115-alt-trading-action-serialize`. Crates come from the repository's
vendored copies.

| Generic function | FDEs | Extent | Raw-equal |
|---|---:|---:|---:|
| `ContentDeserializer::deserialize_struct` | 116 | 540,809 | 503,661 |
| `VariantDeserializer::struct_variant` | 107 | 391,059 | 360,831 |
| other serde 1.0.229 | 216 | 125,634 | 110,517 |
| serde_core 1.0.229 | 204 | 71,742 | 67,358 |
| `ContentDeserializer::deserialize_enum` | 65 | 64,788 | 57,537 |
| content `SeqDeserializer::next_element_seed` | 73 | 63,772 | 58,671 |
| `ContentDeserializer::deserialize_any` | 24 | 39,248 | 35,868 |
| alloc (rustc 1.95.0) | 22 | 10,506 | 10,036 |
| `ContentDeserializer::deserialize_newtype_struct` | 2 | 234 | 194 |
| Total | 829 | 1,307,792 | 1,204,673 |

The 829 complete FDEs come from 317 compiled shapes, taken from builds with
two, four, eight and 32 codegen units. All differences lie in four-byte
relocation fields. No destination is claimed. 740 further matches carry only
probe, derived, drop or sysroot symbols and are not credited. All FDEs were
unregistered when selected.

Inferences: the types are stand-ins. The decimal parser, the 418 error tags
and the two roles in `AuthorizeAqav2RoleAction` have invented names, and the
parser does not scale. Types whose decoder does not match yet stay in the
probe because they shape shared helpers; they earn nothing. Crates keep their
own licenses (serde, rmp-serde and serde_json are MIT or Apache-2.0); the
probe is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-operations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_operations_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It skips extents registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations and the remaining types, among them order
wires, raw EVM data, templates, validator profiles and the node information
requests. No component gate changes.
