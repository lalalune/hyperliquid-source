# RE-005 · further unit layouts of the `Action` decoders

Issue #3912, component `action-wire`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

The decoder crate `src/node115-alt-trading-action-deserialize` and the comparison rules are those of
[RE-010-alt-action-deserializers](../RE-010-alt-action-deserializers/README.md). That packet built its harness with
16, 24, 5, 4 and 3 codegen units. Which functions LLVM keeps whole, and which it inlines, depends on how rustc
splits the crate into units, so other layouts give other target functions. This packet adds six builds:

| Build | Harness | Units | Stored functions |
| --- | --- | ---: | ---: |
| `actions-1` | RE-010 harness | 1 | 6 |
| `actions-6` | RE-010 harness | 6 | 4 |
| `actions-7` | RE-010 harness | 7 | 2 |
| `actions-8` | RE-010 harness | 8 | 1 |
| `maps-3` | `harness/`: `UserOutcomeAction` and `SpotDeployAction` only, plus ordered maps | 3 | 3 |
| `full-2` | `full/`: RE-010 harness plus the same ordered maps | 2 | 7 |

The maps (`src/maps.rs`, `BTreeMap`/`BTreeSet` over twelve key and value types) stand for the state that sits
beside the decoders in the node. Without them, serde's buffered-content generics and the `alloc` collections share a
unit, and the decoders inline differently from #115.

23 target functions (62,708 bytes) that no other window covered are stored and registered:

| Kind | Functions | Bytes |
| --- | ---: | ---: |
| `Deserialize` code of this crate | 14 | 39,045 |
| serde generic tied to an `Action` type (`dependency: vendored-crates`) | 6 | 22,121 |
| serde generic without an established caller (`foundation`, `dependency: vendored-crates`) | 3 | 1,542 |

The largest are the two copies of the MessagePack `visit_enum` of `UserOutcomeAction` at `0x3b49960` and
`0x579ea40` (16,156 B each, `full-2`), with their field and variant readers at `0x3b52cf0`, `0x3b52f70`,
`0x3b53200`, `0x3b532c0`, `0x57a2d60` and `0x57a2ff0`, and five `ContentDeserializer`/`VariantDeserializer`
generics from the same build. Raw byte equality is 58,201 of 62,708 bytes; the rest are relocation fields.

Not stored (`not stored:` in `offline.log`): 9,309 matches already covered by other windows, one drop glue
function (82 bytes of glue cannot show which type it drops), and one helper known only through its caller.
No copy was dropped for calling other functions.

## Not matched

- `SpotDeployAction` `visit_enum`, `0x3b3a5a0` (62,386 B, MessagePack) and `0x3b2db30` (51,810 B, JSON). At one unit
  our bodies are 63,643 and 54,464 B; in every build with maps the variant readers stay outside (1,129 and 1,212 B).
  In #115 `spot_deploy` sits in the unit of serde's content generics; in none of our layouts does it.
- The JSON `visit_enum` of `UserOutcomeAction`, `0x3b4d880` (12,725 B). `full-2` gives 12,441 B, `maps-3` 12,667 B
  with a frame 16 bytes larger.

## Replay

```
python3 research/work-items/RE-005-i3912-decoders-unit-layouts/rebuild.py              replay the stored records
python3 research/work-items/RE-005-i3912-decoders-unit-layouts/rebuild.py --build DIR  rebuild, compare with the stored files
python3 tests/test_i3912_decoder_layouts.py
```

The build needs rustc 1.95.0 and the vendored crates of the repository, and links the checkout to
`/tmp/node115-re005-i3912-decoders` while it runs, because Cargo's crate hashes depend on the path. `--write` stores
new results and registers them in `research/byte-windows/fp-action-wire.json`, pinning the digests of `bodies.bin`
and `comparison.json` in `research/byte-windows.json`. `offline.log` holds the commands and their output.
