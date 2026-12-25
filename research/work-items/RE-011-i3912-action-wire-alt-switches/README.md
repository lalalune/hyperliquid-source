# RE-011 #3912 · action-wire: switch tables of the alt-action serializer and deserializer builds

- Component: action-wire, issue #3912 (data of the identity gate). Partial: 7 more `.rodata` switch tables, all
  with library or drop-glue consumers. No gate changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. Read as data, never run.

## Question

The [action-wire data inventory](../RE-010-node115-action-wire-data-inventory/README.md) leaves about 540 jump
tables referenced by counted action-wire functions without a data window. Which of them do the alt-action
serializer and deserializer harness builds reproduce?

## Method

[switches.py](switches.py) runs `compare()` and `register()` of
[RE-001-node115-decoder-switch-rodata/tables.py](../RE-001-node115-decoder-switch-rodata/tables.py) unchanged, then
the GNU objdump check of [RE-001-node115-rust-switch-rodata](../RE-001-node115-rust-switch-rodata/objdump_check.py).
A post-ThinLTO compiled function must equal a registered window outside its zero-filled relocation fields; each
PC32 cell of its relocated `.rodata.*` input section is computed at the #115 addresses (consumer VA plus symbol
offset plus addend minus cell VA); the section must equal #115 without masks, differ at both four-byte shifts, and
three bit flips must be detected. Sections that any registry file already covers (both roots and all shards, read
like `overlaps.py`) would be left out; there were none. Inputs are the 14 serializer settings of
[RE-011-i3912-action-wire-serializer-literals/build.sh](../RE-011-i3912-action-wire-serializer-literals/build.sh)
and the 5 deserializer settings of
[RE-011-i3912-action-wire-deserializer-literals/build.sh](../RE-011-i3912-action-wire-deserializer-literals/build.sh).

## Result (see [offline.log](offline.log))

- 7 sections, 2,072 bytes, 518 cells, 7 consumers, 8 base references; objdump finds every cell destination at an
  instruction of its consumer. One table has two bases; 18 of its cells would be wrong from the first base alone.
- First placing build: serializer `u3` 1, deserializer `u5` 4 and `u3` 2; the other 16 settings add nothing.
- Consumer owners: action-wire/vendored-crates 3 (serde_json `VariantAccess::struct_variant` and serde
  `SerializeStruct` instances), foundation/vendored-crates 2, foundation/rust-core 2 (the `VoteGlobalAction`
  drop glue copies 0x24385a0 and 0x51c4790, which carry the rust-core tag).
- Negative result: no first-party action-wire serializer or decoder switch table is new here. The rest of the
  open jump tables have consumers that these harnesses do not compile to equal code (other packets, or
  windows registered from placed relocation values); they were not broken down here.

## Reproduce

```sh
bash research/work-items/RE-011-i3912-action-wire-serializer-literals/build.sh "$TMPDIR/sw/ser"
bash research/work-items/RE-011-i3912-action-wire-deserializer-literals/build.sh "$TMPDIR/sw/de"
python3 research/work-items/RE-011-i3912-action-wire-alt-switches/switches.py "$TMPDIR/sw"
python3 tools/run_tests.py --only tests/test_action_wire_alt_switches_115.py
```

Registration used `--register` (writes [linked.bin](linked.bin), [records.json](records.json), the
`*-aw-alt-switch.json` shards and their digests in `research/data-windows.json`).
