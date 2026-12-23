# RE-005 · Clone of the global vote action in the unit that serves the action clone (0x3d21090)

- Component: action-wire; dependencies: none. Issues: #3912, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b1e0337861`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (4,652 bytes, 4,417 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d21090` | 4,652 | two | `VoteGlobalAction::clone, copy called by Action::clone (0x3d21090)` |

Builds: `two` is `harness/Cargo.toml`, 2 units.

## What the function does

`0x3d21090` (4,652 bytes) is the derived `Clone::clone` of the global vote action, the enum with one variant per validator vote on a global setting (type and field names inferred by the packets named below).
Its only caller is the clone of the action enum at 0x3d17fc0 (call at 0x3d18b0e).

Five other copies (0x2936420, 0x5102db0, 0x5203f60, 0x542ddb0, 0x565a210) have 4,647 bytes and are registered by RE-001-node115-alt-vote-clones. The bodies differ in one place, the size check before the last copy of a text:

| | node 0x3d21090 | the five other copies |
| --- | --- | --- |
| check of the length | `mov rax, rsi; neg rax; jo; jae` | `test rsi, rsi; jle` |

## What decides the difference (observed in builds)

The harness clones the outcome operation, the global vote action and the validator vote action, alone and as rows of `Vec`, `VecDeque` and `BTreeMap`. The forms of the global vote action clone per codegen-unit count, measured on this harness:

| Units | Lengths of the compiled clone |
| --- | --- |
| 1 | 4,815 |
| 2 | 4,652 (equal to 0x3d21090), 4,808 |
| 3, 5 | 4,647 (equal to the five other copies), 4,657 |
| 4 | 4,647, 4,652, 4,657 |
| 6, 8, 10, 12, 16, 20, 32 | 4,647 only |

So the unit that a copy is compiled in decides its form. The 4,652-byte form appears only in builds with few, large units. That the node's copy also comes from a large unit is an inference from this. The registered build has 2 units.

`allowed: Option<bool>` in the sub-deployer row is a stand-in for the flag: with a plain `bool` rustc 1.95.0 copies the 22-byte row in one move, the node copies it in three (seen in the clone of the outcome operation).

Build devices: 2 codegen units, filler functions, function pointers to container clones as further users. The types come from RE-001-node115-alt-vote-clones and RE-001-i3912-outcome-deploy-clone. The global allocator is tikv-jemallocator 0.6.0, as in the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 31 referenced symbols: 15 different body; 13 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<outcome_clone_units::action::UnvalidatedMap<outcome_clone_units` | `0x3d01f90` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 79 bytes built, 110 in the node |
| `<outcome_clone_units::action::OutcomeDeployOperation as core::clone::Clone>::clone` | `0x3d280b0` | Clone for OutcomeDeployOperation (RE-001-i3912-outcome-deploy-clone) | different body: 3984 bytes built, 4016 in the node |
| `<outcome_clone_units::action::RawMarginTable as core::clone::Clone>::clone` | `0x3d29ce0` | core (rustc-1.95.0-sysroot) clone for RawMarginTable (RE-001-node115-alt-vote-clones) | different body: 268 bytes built, 311 in the node |
| `<outcome_clone_units::l1_map::L1Map<base_types::Address, bool> as core::clone::Clone>::clo` | `0x3d39c10` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, outcome_clone_units::` | `0x3d39a30` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, core::option::Option<` | `0x3d39f30` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, bool> as core::clone:` | `0x3d39d50` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-collect-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, u8> as core::clone::C` | `0x3d39ad0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-collect-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, u32> as core::clone::` | `0x3d39e90` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-collect-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::text::Text, u64> as core::clone::` | `0x3d398f0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-collect-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::action::Hash, bool> as core::clon` | `0x3d39cb0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::action::Index, bool> as core::clo` | `0x3d39df0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-collect-link) | different body: 114 bytes built, 153 in the node |
| `<outcome_clone_units::l1_map::L1Map<outcome_clone_units::action::PerpCoin, core::option::O` | `0x3d39990` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | different body: 114 bytes built, 153 in the node |
| `<alloc::vec::Vec<outcome_clone_units::action::User> as core::clone::Clone>::clone` | `0x3d9ff50` | alloc (rustc-1.95.0-sysroot) _ZN67_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$c (RE-002-node115-thinlto-import-link) | different body: 143 bytes built, 159 in the node |
| `<alloc::vec::Vec<outcome_clone_units::action::Index> as core::clone::Clone>::clone` | `0x3da07a0` | alloc (rustc-1.95.0-sysroot) _ZN67_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$c (RE-002-node115-thinlto-import-link) | different body: 256 bytes built, 288 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-vote-action-clone-two-units/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-vote-action-clone-two-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
