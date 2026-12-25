# Stake gate of an account, all three copies

- Component: exchange; dependencies: none. Issues: #3919 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1b0db5a579`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,473 bytes, 3,284 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c59480` | 1,243 | central | `fees_stake_gate::gate::gate_compact` |
| `0x55cf5d0` | 1,115 | timed | `fees_stake_gate::gate::gate_compact` |
| `0x55cfa30` | 1,115 | timed | `fees_stake_gate::gate::gate_extended` |

Builds: `timed` is `harness/Cargo.toml`, 8 units, flags `['--cfg', 'f0', '--cfg', 'f1', '--cfg', 'f2', '--cfg', 'f3', '--cfg', 'o0', '--cfg', 'o1', '--cfg', 'o2', '--cfg', 'o3', '--cfg', 'o4', '--cfg', 'o5', '--cfg', 'o6', '--cfg', 'o7', '--cfg', 'o8', '--cfg', 'o9', '--cfg', 'o10', '--cfg', 'o11', '--cfg', 'o12', '--cfg', 'o13', '--cfg', 'o14', '--cfg', 'ra', '--cfg', 'ri', '--cfg', 'sa', '--cfg', 'si', '--cfg', 'vi', '--cfg', 'vn', '--cfg', 'w0']`; `central` is `harness/Cargo.toml`, 2 units, flags `['--cfg', 'f2', '--cfg', 'f3', '--cfg', 'o0', '--cfg', 'o6', '--cfg', 'o8', '--cfg', 'o9', '--cfg', 'o13', '--cfg', 'vi', '--cfg', 'w0', '--cfg', 'ra', '--cfg', 'vn', '--cfg', 'sa', '--cfg', 'each']`.

**What the functions do (observed in the node).** The stake gate of an account. The last argument is an optional additional stake category in one byte (0..3; 4 is `None`): the cursor `0x294ceb0` compares it with the category index and adds one to the count (`0x2c58c70`) of the category equal to it. The owner check and the volume check run only when a category is given. `0x2c59480` and `0x55cf5d0` read the compact state layout, `0x55cfa30` the one in which everything behind the dex vector is 0xb70 bytes further.

1. With an additional category: if the ring-or-tree map at +0x40a0 (address to optional address) has an owner for the user, the result is error tag 0x118.
2. With an additional category: the scaled volume of the user and of all its sub-accounts (IndexMap at +0x3c58, rows of 0x40 bytes, address at +0x18) is added up. More than 2,000,000,000 gives tag 0x119.
3. Four amounts are collected into a vector (`0x235a050`, `0x5b7a610`, `0x5b9c890`); the first failure is returned as it is (112 bytes).
4. The sum of the four (reported and saturated on overflow, `qtys/mod.rs:835:1`) is compared with the free stake of the user (`0x3c3bf50`, staking state at +0xd88). No account or less free stake than the sum gives tag 0x11a, otherwise the result is tag 0x1a2 (no error).

The code shows that the user is passed by value: a reference parameter lets LLVM read the address from the argument again after the lookup, while the node writes it into the iterator before the lookup. The vector of the four amounts is returned to the gate and added up there.

In `0x2c59480` the fold over the user and the sub-accounts is inlined and calls the volume function `0x2a8ae60`; the two timed copies call the fold itself (`0x5ab7f60`, `0x5ab80d0`). The source is the same except for the spelling of that sum: `fold` for the timed copies, `for_each` with a running sum (cfg `each`) for `0x2c59480`. No build was found in which one spelling gives all three bodies, so which one the node's source uses is open.

**Inferred.** All names, the meaning of the maps and amounts, the four categories behind the counter, and the variants of the error type (stand-ins that fix size, alignment, the free tag value and the drop glue). The bodies of `demand`, `free_balance` and `overflow` are placeholders; only their call sites are compared.

**Build devices.** Codegen unit count, fillers (`f0`..`f3`, `w0` in `filler.rs`), other users of the maps, the fold and the lookups (`other.rs`, cfg `o0`..`o14`), inline attributes behind cfg names (`sa`, `si`, `vn`), a second start value for the fold, the owner map in a crate of its own (`owners`) and the allocator in another one (`outside`). They decide only what stays a function of its own and are no claim about the node's source.

**Owner.** The callers are action-dispatch (`0x2962880`, `0x2c5f370`, `0x50a57e0`), exchange (`0x2c4fa30`, `0x55bd010`, `0x55daa20`) and assets (`0x2c57e90`, `0x55cdd30`) functions, none is a fees function; the category cursor `0x294ceb0` has the panic location l1/src/exchange/stake_requirement.rs:5:62. The cases are therefore registered as `exchange`. `src/exchange/src/stake_requirement.rs` has a readable reconstruction of `0x2c59480` (`check_stake_requirement`).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 10 different body; 4 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<core::result::Result<core::convert::Infallible, fees_stake_gate` | `0x50f0280` | core::ptr::drop_in_place of shared Error on spot deployment cleanup (RE-001-i3906-foundation-relocations-wave6) | different body: 271 bytes built, 755 in the node |
| `core::ptr::drop_in_place::<fees_stake_gate::gate::Error>` | `0x277e390` | exact copy of node115-re004-deploy-drop-50f0280; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 267 bytes built, 755 in the node |
| `<core::iter::adapters::chain::Chain<core::iter::sources::once::Once<[u8; 20]>, core::iter:` | `0x5ab7f60` | Compact segmented user volume fold (RE-004-i3913-b-segments) | different body: 238 bytes built, 363 in the node |
| `<core::iter::adapters::chain::Chain<core::iter::sources::once::Once<[u8; 20]>, core::iter:` | `0x5ab80d0` | same compiled body as node115-fees-b-segments-compact-5ab7f60, but 4 of 4 callee (RE-001-node115-exact-copy-registration) | different body: 238 bytes built, 363 in the node |
| `<fees_stake_gate::state::State<0>>::volumes` | `0x2a8ae60` | Seeded user volumes fold compact (RE-001-i3913-fees-relocations-wave2) | different body: 532 bytes built, 565 in the node |
| `<alloc::vec::Vec<fees_stake_gate::state::Wei> as alloc::vec::spec_from_iter::SpecFromIter<` | `0x235a050` | Exchange stake requirement collector at (Rust ABI probe, cursor and allocation c (RE-010-i3919-exchange-relocations-wave2) | different body: 510 bytes built, 542 in the node |
| `<alloc::vec::Vec<fees_stake_gate::state::Wei> as alloc::vec::spec_from_iter::SpecFromIter<` | `0x5b7a610` | Exchange stake requirement collector at (Rust ABI probe, cursor and allocation c (RE-010-i3919-exchange-relocations-wave2) | different body: 510 bytes built, 542 in the node |
| `<alloc::vec::Vec<fees_stake_gate::state::Wei> as alloc::vec::spec_from_iter::SpecFromIter<` | `0x5b9c890` | Exchange stake requirement collector at (Rust ABI probe, cursor and allocation c (RE-010-i3919-exchange-relocations-wave2) | different body: 510 bytes built, 542 in the node |
| `outside::free_balance` | `0x3c3bf50` | staking free_balance complete function (RE-008-i3928-staking-bound-relocations-115) | different body: 48 bytes built, 770 in the node |
| `outside::overflow` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-stake-gate/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-stake-gate/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
