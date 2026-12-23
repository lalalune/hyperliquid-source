# RE-005 · SpotDeployAction and UserOutcomeAction read from buffered content (MessagePack error type)

- Component: action-wire; dependencies: none. Issues: #3912, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e347e49296`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,261 bytes, 2,929 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3b5c2e0` | 1,087 | main-u1 | `SpotDeployAction::deserialize from ContentDeserializer<rmp_serde Error>, deserialize_enum inlined (0x3b5c2e0)` |
| `0x3b5e6b0` | 1,087 | main-u1 | `UserOutcomeAction::deserialize from ContentDeserializer<rmp_serde Error>, deserialize_enum inlined (0x3b5e6b0)` |
| `0x57a6ad0` | 1,087 | main-u1 | `UserOutcomeAction::deserialize from ContentDeserializer<rmp_serde Error>, deserialize_enum inlined (0x57a6ad0)` |

Builds: `main-u1` is `harness/Cargo.toml`, 1 units.

## What the functions do

The three functions read an enum payload of `Action` from serde's buffered `Content` with the rmp-serde error type. A content of kind string
(tags 0xc, 0xd) is a unit variant. A map (tag 0x15) must have exactly one entry, else the error is `invalid value: map, expected map with a single key`.
Everything else gives `invalid type: ..., expected string or map`. The variant and its value then go to the payload's `visit_enum`.

- `0x3b5c2e0`: callee 0x3b3a5a0 (62,386 bytes, not registered); result tag for an error 0x8000000000000010 (16 niche values). Callers: 0x36b71ad, 0x36bb718, 0x36bda18 in `Action::deserialize`.
- `0x3b5e6b0`: callee 0x3b49960 (`UserOutcomeAction` visitor); error tag 0x8000000000000003.
- `0x57a6ad0`: the same reader in another unit, callee 0x579ea40.

## Why they were still open (observed in builds)

The other enum readers of the node are instances of serde's `ContentDeserializer::deserialize_enum` (1,114 bytes with a niche error tag, frame 0x130). These three have 1,087 bytes and frame 0xf0.
They lie directly behind the `Serialize` functions of the same type, so they are the payload's own `deserialize`, with `deserialize_enum` inlined into it. The inlined copy shares two more stack slots.
The JSON error twins (0x3b5bf90, 0x3b5e360, 835 bytes) are the same function and were matched before.

The harness takes the payload types from `src/node115-alt-trading-action-deserialize` and builds one codegen unit, so that `deserialize_enum` has a single caller in its unit.
It uses the readers as function pointers. They stand for callers in other units: without them LLVM drops `mov rax, rbx` and makes a tail call (1,102 bytes).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 10 equal body; 3 different body; 2 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_core::private::content::Content>` | `0x3b62630` | serde_core 1.0.229 _ZN4core3ptr58drop_in_place$LT$serde_core..private..content.. (RE-002-node115-deps-wave-newtypes) | same length, 20 fixed bytes differ |
| `core::ptr::drop_in_place::<serde_core::private::content::Content>` | `0x57aa810` | serde_core 1.0.229 _ZN4core3ptr58drop_in_place$LT$serde_core..private..content.. (RE-002-node115-deps-wave-newtypes) | same length, 20 fixed bytes differ |
| `<<node115_alt_trading_action_deserialize::user::user_outcome::UserOutcomeAction as serde_c` | `0x3b49960` | Deserialize for UserOutcomeAction (RE-005-i3912-decoders-unit-layouts) | different body: 16510 bytes built, 16156 in the node |
| `<<node115_alt_trading_action_deserialize::user::user_outcome::UserOutcomeAction as serde_c` | `0x579ea40` | Deserialize for UserOutcomeAction (RE-005-i3912-decoders-unit-layouts) | different body: 16510 bytes built, 16156 in the node |
| `<<node115_alt_trading_action_deserialize::deploy::spot_deploy::SpotDeployAction as serde_c` | `0x3b3a5a0` | nothing | different body: 62980 bytes built, 62386 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-content-enum-readers/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-content-enum-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
