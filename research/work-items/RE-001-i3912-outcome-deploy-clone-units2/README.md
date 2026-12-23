# RE-001 #3929: functions of node #115 from the i3912-outcome-deploy-clone harness at other codegen-unit counts

- Component: foundation; dependencies: none. Issues: #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7bf9c1f45e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (6,465 bytes, 5,804 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x510e650` | 3,233 | vote_clones_probe-u2 | `<vote_clones::action::OutcomeDeployOperation as core::clone::Clone>::clone` |
| `0x52076d0` | 3,232 | vote_clones_probe-u2 | `<vote_clones::action::OutcomeDeployOperation as core::clone::Clone>::clone` |

Builds: `vote_clones_probe-u2` is [RE-001-i3912-outcome-deploy-clone](../RE-001-i3912-outcome-deploy-clone/) `probe/Cargo.toml`, target `vote_clones_probe`, 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 27 referenced symbols: 17 equal body; 3 different body; 3 same length; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<vote_clones::action::PricedTemplateInstance>` | `0x51c7250` | core::ptr::drop_in_place::<alt_state_decode::votes::UnvalidatedTemplateInstance> (RE-008-alt-exchange-book-multi) | different body: 152 bytes built, 104 in the node |
| `core::ptr::drop_in_place::<vote_clones::action::Template>` | `0x50f15b0` | core (rustc-1.95.0-sysroot) drop_in_place of Template (RE-001-node115-alt-vote-maps) | same length, 408 fixed bytes differ |
| `core::ptr::drop_in_place::<vote_clones::action::Template>` | `0x51c5bc0` | core (rustc-1.95.0-sysroot) drop_in_place of Template (RE-001-node115-alt-vote-maps) | different body: 179 bytes built, 644 in the node |
| `<alloc::collections::vec_deque::VecDeque<(vote_clones::action::Text, vote_clones::action::` | `0x58520a0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-hashbrown-residual-containers-link) | different body: 924 bytes built, 1210 in the node |
| `<vote_clones::action::PricedTemplateInstance as core::clone::Clone>::clone` | `0x5115b70` | Clone for UnvalidatedTemplateInstance (outcome template id, keyword map, deploye (RE-009-node115-abci-template-instance-clone) | same length, 12 fixed bytes differ |
| `<vote_clones::action::PricedTemplateInstance as core::clone::Clone>::clone` | `0x520d500` | Clone for UnvalidatedTemplateInstance (outcome template id, keyword map, deploye (RE-009-node115-abci-template-instance-clone) | same length, 12 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-i3912-outcome-deploy-clone/probe/Cargo.toml
python3 -B research/work-items/RE-001-i3912-outcome-deploy-clone-units2/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
