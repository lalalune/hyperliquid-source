# RE-011 #3912 · action-wire: literal sections of the alt-action serializer builds

- Component: action-wire, issue #3912 (data of the identity gate). Partial: this registers 53 more `.rodata`
  literal sections; it does not close the action-wire data, jump tables or relocation records. No gate changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses (equal to
  file offsets in `.rodata`). The binary is read as data and never run.

## Question

The [action-wire data inventory](../RE-010-node115-action-wire-data-inventory/README.md) leaves 1,559 `.rodata`
constants referenced by counted action-wire functions without a data window. [refs.py](refs.py) counts 419 references to them from windows of [RE-010-alt-action-serializers](../RE-010-alt-action-serializers/README.md), which has a
buildable harness. Which of those constants does the harness reproduce as complete compiled input sections?

## Method

[build.sh](build.sh) builds that packet harness in five of the settings of its `rebuild.py` `BUILDS` (same fixed
source path `/tmp/node115-re010-action-serializers`, rustc 1.95.0, `--offline --locked`, `-C save-temps`):
`u24` and `u3` (no features, 24 and 3 codegen units), `u3-sep-inl` (`separate-unit,inline-maps`, 3), `u16-inl`
(`inline-maps`, 16) and `u4-sep` (`separate-unit`, 4).

[replay.py](replay.py) runs `compare()` of [RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md)
unchanged, over every registered node115 window with an exact FDE extent: a compiled function must equal the window
except zero-filled relocation fields; the literal must be a whole relocation-free `.rodata.*` input section reached by
a PC32 field of that function at the decoded RIP operand; its bytes must equal #115 without masks and differ at a
one-byte shift either way, and each of three bit flips must be detected. A section that any registry file already
covers (both registry roots and all their shards, read like `overlaps.py`) is left out. Each section takes the
component and dependency tag of its first matching consumer window; that names one consumer, not exclusive ownership.

## Result (see [offline.log](offline.log))

- 53 sections, 1,143 bytes, all raw-equal, 47 distinct payloads, from 32 consumer windows; 52 reached by `lea`,
  one by `movups`. 0 candidates were already registered.
- Per build (first build that placed the section): `u24` 8, `u3` 11, `u3-sep-inl` 27, `u16-inl` 0, `u4-sep` 7.
- By consumer owner: action-wire 46, action-wire/vendored-crates 1, foundation/vendored-crates 3,
  evm/vendored-crates 2, staking/vendored-crates 1. The 46 first-party sections are field and type names of
  `SpotDeployAction` (consumer 0x3b58cc0, 19 sections), hip3 deploy, validator, vault and sub-account payload serializers.
- 47 of the sections (844 bytes) contain constants listed open in the data inventory `coverage.tsv` (refs.py);
  the other six are referenced by consumers outside the counted functions or were not in that snapshot.

## Negative results and limits

- The other open constants with consumers in RE-010-alt-action-serializers are not complete unmerged input
  sections of these builds (merged string sections, sections with relocations, interior references or code that
  differs in these settings) or are jump tables, which this method does not take. Not broken down further.
- The `u16-inl` build adds nothing beyond the earlier builds.
- Consumers registered from placed relocation values (RE-010-i3912-action-wire-relocations-wave1 and
  -remaining-relocations, 941 of the open references) have no build here.

## Reproduce

```sh
bash research/work-items/RE-011-i3912-action-wire-serializer-literals/build.sh "$TMPDIR/lit"
python3 research/work-items/RE-011-i3912-action-wire-serializer-literals/replay.py "$TMPDIR/lit"
python3 tools/run_tests.py --only tests/test_action_wire_serializer_literals_115.py
```

Registration used `--register`, which writes [compiled.bin](compiled.bin), [records.json](records.json), the
`*-aw-ser-literal.json` shards and their digests in `research/data-windows.json`.
