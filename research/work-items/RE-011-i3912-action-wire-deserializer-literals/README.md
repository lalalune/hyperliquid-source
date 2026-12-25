# RE-011 #3912 · action-wire: literal sections of the alt-action deserializer builds

- Component: action-wire, issue #3912 (data of the identity gate). Partial: 11 more `.rodata` literal sections,
  none of them first-party. No gate changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses (file offsets in
  `.rodata`). The binary is read as data and never run.

## Method

Same as [RE-011-i3912-action-wire-serializer-literals](../RE-011-i3912-action-wire-serializer-literals/README.md):
[replay.py](replay.py) is that packet script with the harness, the build keys and the shard suffix
(`aw-de-literal`) changed. [build.sh](build.sh) builds the
[RE-010-alt-action-deserializers](../RE-010-alt-action-deserializers/README.md) harness at the five codegen-unit
counts of its `rebuild.py` `UNITS` (24, 16, 5, 4, 3), fixed source path `/tmp/node115-re010-action-deserializers`,
rustc 1.95.0, `--offline --locked`, `-C save-temps`.

## Result (see [offline.log](offline.log))

- 11 sections, 174 bytes, all raw-equal, from 5 consumer windows, all reached by `lea`; 0 already registered.
  First placing build: `u5` 8, `u3` 3; `u24`, `u16` and `u4` add nothing.
- Consumer owners: action-wire/vendored-crates 6 (serde_json and serde `ContentDeserializer` instances),
  foundation/vendored-crates 4, foundation/rust-core 1. No first-party literal of the decoders is new here: the
  earlier literal and switch packets already hold the ones this method accepts.

## Reproduce

```sh
bash research/work-items/RE-011-i3912-action-wire-deserializer-literals/build.sh "$TMPDIR/dlit"
python3 research/work-items/RE-011-i3912-action-wire-deserializer-literals/replay.py "$TMPDIR/dlit"
python3 tools/run_tests.py --only tests/test_action_wire_deserializer_literals_115.py
```

Registration used `--register` (writes [compiled.bin](compiled.bin), [records.json](records.json), the
`*-aw-de-literal.json` shards and their digests in `research/data-windows.json`).
