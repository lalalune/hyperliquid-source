# RE-005 / #3912: the two `SpotDeployAction` readers `0x3b2db30` and `0x3b3a5a0`
- Component ID: `action-wire`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (bodies, frames, referents); inference (Rust names, serde attributes)
- Scope: two serde-derived `Visitor::visit_enum` bodies. Callees are compared but not claimed. No progress gate is requested.
## Result
| Function | Reads | Size | Raw-equal | Relocated fields |
| --- | --- | ---: | ---: | ---: |
| `0x3b2db30..0x3b3a592` | JSON (`serde_json`, through buffered content) | 51,810 | 48,196 | 1,020 |
| `0x3b3a5a0..0x3b49952` | MessagePack (`rmp_serde`, through buffered content) | 62,386 | 58,337 | 1,109 |

Every byte outside the relocated fields is equal; CIE, CFI and LSDA agree. The bodies hold the readers of all sixteen variants inline, so
they fix the variant order, the field order and the field types of `SpotDeployAction` that show in reading. `model.patch` lists what changes
against `src/node115-alt-trading-action-deserialize`:
- `RegisterToken2.spec` is wrapped like the payload of `RegisterToken` (`Unvalidated<TokenSpec>`).
- `full_name`, `blacklist_users` and `n_seeded_levels` are filled by `#[serde(default)]`, not by the missing-field route of `Option`.
- `RegisterSpot.tokens` is read as an array of two, not as a pair.
- `usize` for `spot`, `n_orders` and `n_seeded_levels` is a choice; `u64` was not tested in the final layout.
## What decided the last byte
Both bodies were one fixed byte off for a long time: `or al, bl` in the node against `or bl, al`, at `+0xc52c` and `+0xee60`, where the
unwind path of `RegisterToken2` decides whether to free the name of `spec`. LLVM's ArgumentPromotion had rewritten the local
`drop_in_place::<Unvalidated<TokenSpec>>` to take capacity and pointer by value. In the node it still takes the pointer: the inlined copy
then starts with an alias-scope marker, which delays one branch merge until after Reassociate. The drop keeps its pointer argument if
something outside its codegen unit refers to it. `hold` in `model.patch` does that here: a small function next to the type that owns a
`TokenSpec` while calling something. Which node function has this role is unknown.
## Build devices, not claims about the node
`hold`, the maps, vectors and queues in `main.rs`, the enum `Small` around the action, and the unit counts (16 for the model, 5 for the
program) only place the generic code in codegen units.
## Reproduce
From the repository root, rustc and cargo 1.95.0, offline, no target code executed:
```
bash research/work-items/RE-005-i3912-spot-deploy-readers/build.sh work/spot-deploy-1   # about two minutes
python3 -B research/work-items/RE-005-i3912-spot-deploy-readers/check.py --build work/spot-deploy-1
python3 -B research/work-items/RE-005-i3912-spot-deploy-readers/check.py
```
Two fresh builds in different directories gave the same `census.json` and `bodies.bin`. `offline.log` is the output of the last command.
## Checks
- Positive: whole FDE, CIE, CFI and LSDA equality; every relocated field resolved.
- Corruption: a changed fixed byte and a changed LSDA byte are rejected.
- Negative: with the other operand order (the build without `hold`) each body has exactly one fixed difference.
## Gaps
- One direct callee of the MessagePack reader, `0x39c76e0` (4,607 bytes, a `ContentDeserializer::deserialize_struct`), is 4,182 bytes in
  this build. All other callees that the build contains are equal outside relocations.
- The MessagePack `deserialize_enum` in front of this reader, `0x3b5c2e0` (1,087 bytes), is 1,114 bytes in this build.
