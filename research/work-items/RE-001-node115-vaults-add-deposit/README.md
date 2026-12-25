# Vault follower shares after a deposit (0x44ad9e0)

- Component: vaults; dependencies: none. Issues: #3925.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `54976ad450`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,367 bytes, 2,249 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x44ad9e0` | 2,367 | main | `<hl_i3925_dep_bin::vault::Vault>::add_deposit` |

Builds: `main` is `harness/bin/Cargo.toml`, 5 units.

`Vault::add_deposit` at 0x44ad9e0 (2,367 bytes, called from the deposit core 0x44ae810 and from 0x44af2f0). Names are inferred; offsets, constants, order and calls are read from the node.

What the function does:

- `total` = value of the vault before the deposit (argument) plus the deposit, a saturating add with an overflow report (`l1/src/qtys/impl_ntl.rs` 70:1), not below zero.
- For a positive deposit it adds up the current value of the vault (0x44a9430 for vault +0x8c) and of its children (relationship tag 2, a `BTreeSet` of 20-byte addresses), also with a saturating add; its overflow report is at `l1/src/qtys/mod.rs` 834:1. Nothing uses this sum; the calls remain.
- It collects `share * before / 1e6` of every follower (map at +0x50, 72-byte rows) into a new map, adds `deposit / 1e6` to the entry of the depositor, and writes `amount / total` back as the share of each user (0x3cd3550 and 0x3f19c20: entry and or_insert; a new follower gets the time argument twice).
- The share is 0 below 1e-7, when an amount is not finite, when the total is below 1e-15, or when the quotient is not finite.
- A last walk over all followers has no effect. The harness writes it as a sum of the shares whose result is unused; that is an example that gives these bytes.

What decided the match:

- `ratio` lies in another crate than the function. Then the two tests of the total are joined only after the loop invariants were moved (`lea r15` before `or bl, cl`).
- The last sum is a method of its own (`total_share`) over `values()`. Written in the body, it gives the same length with two registers exchanged.

Build devices, not claims about the node: 5 codegen units, three weights in `partition.rs` (code on the types `L1Map`, `BTreeMap` and `Vault` that keeps their units apart), an unused second copy of the child address in `equity`, and `#[inline(never)]` stubs for the callees 0x44a9430 and 0x4524e40 with the calling contract only. The map functions of the harness are not claimed equal to those of the node here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 7 different body; 6 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<hl_i3925_dep_bin::vault::l1_map::L1Map<[u8; 20], f64> as core::iter::traits::collect::Fro` | `0x3bcc440` | staking l1map_from_iter_addr_u64_80b complete function (RE-008-i3928-staking-bound-relocations-115) | different body: 558 bytes built, 354 in the node |
| `<hl_i3925_dep_bin::vault::AmountContext>::vault_amount` | `0x44a9430` | vaults vault_amount (RE-007 i3925-b3 reconstruction; lead l1/src/vault/mod.rs) (RE-007-node115-vaults-identity-batch-3) | different body: 75 bytes built, 895 in the node |
| `<hl_i3925_dep_bin::vault::l1_map::Entry<[u8; 20], hl_i3925_dep_bin::vault::FollowerState>>` | `0x3f19c20` | foundation base/src/l1_map Entry::or_insert monomorphization (RE-012-node115-wav (RE-001-node115-l1map-dispatch-references) | different body: 303 bytes built, 296 in the node |
| `<hl_i3925_dep_bin::vault::l1_map::Entry<[u8; 20], f64>>::or_default` | `0x3f170d0` | Foundation L1 map Entry::or_default (RE-001-node115-foundation-map-layouts) | different body: 276 bytes built, 256 in the node |
| `<hl_i3925_dep_bin::vault::l1_map::L1Map<[u8; 20], hl_i3925_dep_bin::vault::FollowerState>>` | `0x3cd3550` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 1048 bytes built, 1119 in the node |
| `<hl_i3925_dep_bin::vault::l1_map::L1Map<[u8; 20], f64>>::entry` | `0x3cd3dd0` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 1048 bytes built, 1103 in the node |
| `hl_i3925_dep_base::report` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 38 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/mod.rs:834:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-vaults-add-deposit/harness/bin/Cargo.toml
python3 -B research/work-items/RE-001-node115-vaults-add-deposit/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
