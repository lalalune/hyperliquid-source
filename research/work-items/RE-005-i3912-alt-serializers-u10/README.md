# RE-005 · RE-010 `Action` serializer harness, default features at 10 codegen units

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF
virtual addresses. The captured node was only read, never executed.

## Result

This is the companion of `RE-005-i3912-alt-serializers-u16`, with the same method. The unchanged RE-010 harness
(`src/node115-alt-trading-action-serialize` and `research/work-items/RE-010-alt-action-serializers/harness`)
is compiled with default features and **10** codegen units, a setting RE-010 does not build. The
RE-010 `search()` runs unchanged: bytes equal outside relocation fields, string literals and jump
tables equal at each operand, library generics of 128 bytes or more identified by code, and other
functions accepted only through an accepted caller.

The search accepts 3,526 functions. **21 of them (16,190 bytes) are registered by no other
packet.** They are relocation-qualified whole `.text` FDEs, and the per-function equal-in-place
counts are in `offline.log`.

| Kind | Functions | Bytes | Registered as |
| --- | ---: | ---: | --- |
| `Serialize` of a payload type | 9 | 6,684 | `action-wire`, first-party |
| serde / serde_json generic, no payload caller established | 12 | 9,506 | `foundation`, `dependency: vendored-crates` |

The payload rows are 3 copies of `types::Signature` (860 B each), 2 + 2 copies of
`deploy::hip3_deploy::Hip3SchemaInput` (899 B and 691 B) and 2 copies of `types::Cancel` (462 B).
The generic rows are serde_core `SerializeMap::serialize_entry` (6 x 1,234 B), serde_json
`SerializeTupleVariant::serialize_field` (226 B and 2 x 228 B), `SerializeStruct::serialize_field` (2 x 537 B)
and `SerializeTuple::end` (346 B). As in RE-010, a library generic is attributed to the payload
only when an accepted payload record calls it. Here none does, so the generics count under
`foundation` with the dependency tag. They are not first-party credit.

`comparison.json` also stores the 5 accepted callers that establish the caller-evidence rows.
Other packets register those, and this packet does not count them.

## Layout dependence

The build goes through the fixed symlink `/tmp/node115-re005-i3912-twins-a` (see the u16 packet:
crate hashes include the checkout path, and rustc orders codegen units by them). A second clean build
reproduces the 26 stored records. One control through another path (`/tmp/node115-re005-i3912-twins-b`,
`--path`) reports 15 functions: 10 of the 21 here, plus 5 that this packet does not register
(`Counter` at 0x28e6150 and 0x53af0b0, `OrderAction` at 0x36ada30, `OrderBuilderInfo` at 0x36ae930 and
`SystemBoleAction` at 0x46ab920). Both runs are in `offline.log`.

## Not claimed

- No new source. The indented JSON arms at 0x36aef70 and the owned-buffer MessagePack arms at
  0x36b3f80 remain unmatched.
- No gate in `research/progress.json` changes.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-alt-serializers-u10
python3 $P/rebuild.py
python3 $P/rebuild.py --build work/i3912/alt-u10-build
python3 -m unittest tests/test_action_wire_i3912_alt_serializers_u10_115.py
```

The first command replays the records against #115. The second is a clean build into a new
directory that must give the same records. rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,
10 codegen units, offline vendored crates.
