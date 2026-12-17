# RE-002 #3929 · Serde content decoders in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`, and
`rust-alloc` for 15 collection functions. Question: which of the large
repeated decoders are Serde's generic `ContentDeserializer`, and for which
payload shapes?

## Evidence

An internally tagged enum is first buffered as Serde `Content`, then each
payload is decoded from that buffer. The target names the payload structs,
fields and aliases in its "struct X with N elements", "missing field" and
"duplicate field" texts, and the helper calls show which fields are newtypes.
`src/` declares one tagged enum with such payloads and reads it with
`rmp_serde::from_slice` and `serde_json::from_str`. Payload structs start from
`src/node115-alt-trading-action-serialize`, hex scalars from
`RE-008-alt-vote-trackers`. Crates come from the repository's vendored copies.

| Generic function | FDEs | Extent | Raw-equal |
|---|---:|---:|---:|
| `ContentDeserializer::deserialize_struct` | 338 | 1,471,681 | 1,353,457 |
| `ContentDeserializer::deserialize_any` | 52 | 88,603 | 80,925 |
| `ContentDeserializer::deserialize_newtype_struct` | 126 | 69,677 | 65,928 |
| content `SeqDeserializer::next_element_seed` | 62 | 34,655 | 31,614 |
| `ContentDeserializer::deserialize_enum` | 24 | 23,616 | 21,008 |
| other serde 1.0.229 | 118 | 60,784 | 54,887 |
| serde_core 1.0.229 | 141 | 44,190 | 40,855 |
| rmp-serde 1.3.0 | 4 | 7,835 | 7,345 |
| alloc (rustc 1.95.0) | 15 | 3,125 | 2,938 |
| Total | 880 | 1,804,166 | 1,658,957 |

The 880 complete FDEs come from 268 compiled shapes, built with two and with
16 codegen units. All differences lie in four-byte relocation fields. No
destination is claimed. 268 further matches carry only probe, derived, drop
or sysroot symbols and are not credited. All FDEs were unregistered.

Inferences: payload and scalar types are stand-ins. A match fixes field
order and field kinds as far as the code depends on them, but not the node's
own type names or modules. Payload types whose decoder
does not match yet stay in the probe because they shape shared helpers; they
earn nothing. Crates keep their own licenses (serde, rmp-serde and serde_json
are MIT or Apache-2.0); the probe is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-content
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_content_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
It skips extents registered by other packets, so later registrations can
shrink its output. Build results are in [offline.log](offline.log).

Open: relocation destinations and the remaining payload types, among them
orders, modifies, vault creation, global settings, raw EVM transactions and
the outcome deployment records. No component gate changes.
