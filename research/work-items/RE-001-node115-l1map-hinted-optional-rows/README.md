# MessagePack readers of two L1Map values that own an optional buffer, second copies

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1f77214eff`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,368 bytes, 3,155 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x597ae30` | 963 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<family_b::votes::ReferenceOracleScalar, family_b::votes::Unvalidate` |
| `0x5985e20` | 997 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<family_b::exch::Spot, core::option::Option<family_b::misc::Range>> ` |
| `0x59a79c0` | 695 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<family_b::votes::ReferenceOracleScalar, family_b::votes::Unvalidate` |
| `0x59bc1b0` | 713 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<family_b::exch::Spot, core::option::Option<family_b::misc::Range>> ` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: the four functions are `visit_map` (0x597ae30, 0x5985e20) and `visit_seq` (0x59a79c0, 0x59bc1b0) of two maps in the address range 0x5970000..0x59d0000, where each map reader of an earlier range occurs again. The rows have 56 and 40 bytes (0x4924 and 0x6666 rows in the first allocation, 1 MiB divided by the row size). The first map reads its key as the enum `ReferenceOracleScalar` (string at the call, two variants, first name `usdtUsdcPx`) and its value through 0x499a690, the known decoder of `UnvalidatedReferenceOracleConfigChange`. The second one reads its key as a newtype with the name `Spot` and its value, after a nil test, through the struct reader 0x4bef5b0. The rows then go to `from_unique_rows` (0x4db9b00, 0x4db2f80); its `None` gives the error "duplicate key".
They differ from the matched earlier copies 0x374f7b0, 0x3754800, 0x37ab1a0 and 0x37ad8b0 in two places. The first is the start: the length hint stays in a register, and that register is stored where the earlier copies store the constant 0. The second is the landing pad of `grow_one`, which frees the buffer of the row that could not be added: here the capacity is tested once with a signed compare (`test rbx, rbx; jle`), in the earlier copies as `lea rax, [rbx*2]; test rax, rax; je`. Both tests skip the capacity 0 and the niche value 0x8000000000000000 of the empty option.
Inferred: the type names. `ReferenceOracleScalar`, `UnvalidatedReferenceOracleConfigChange` and `Spot` come from strings that the node passes to serde. `Range` (an order size and a list of points) is the name in the record crate.
Harness: the records are those of the crate `l` of RE-005-i3912-l1map-rmp-visitors-2, the map is crate `m2` of RE-001-node115-foundation-l1-map-serde-visitors; both are used unchanged. In `m2` the helper that turns the length hint into an empty vector sits in another module than the visitor.
Build devices: 3 codegen units, and two more maps in `main` that are not compared (`MarginTableId -> MarginTableSerde`, `Px -> Level<SpotMarket>`). They only decide which code shares a codegen unit. In the equal build the map code, `alloc::vec` and the stable sort of `core` are in one unit and the rmp-serde decoder in another. With the two maps alone none of the counts 1, 2, 3, 4, 5, 6, 8, 12 and 16 gave equal bodies; with all four maps only 3 did, out of 1, 2, 3, 4, 5, 6, 8, 12, 16, 24, 48 and 64. Neither the unit count nor the two extra maps say anything about the build of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 11 equal body; 3 different body; 2 static or table; 2 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<fa` | `0x499a690` | Decoder of UnvalidatedReferenceOracleConfigChange (_ZN9rmp_serde6decode25Deseria (RE-010-alt-action-deserializers) | different body: 6931 bytes built, 7034 in the node |
| `<state_map_b::map::L1Map<family_b::exch::Spot, core::option::Option<family_b::misc::Range>` | `0x4db2f80` | same compiled body as node115-fp-map-row-variants-3cb67f0, but 1 of 11 callee/da (RE-001-node115-exact-copy-registration) | different body: 2824 bytes built, 472 in the node |
| `<state_map_b::map::L1Map<family_b::votes::ReferenceOracleScalar, family_b::votes::Unvalida` | `0x4db9b00` | foundation L1Map::from_unique_rows for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-nested) | different body: 2980 bytes built, 459 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-hinted-optional-rows/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-hinted-optional-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
