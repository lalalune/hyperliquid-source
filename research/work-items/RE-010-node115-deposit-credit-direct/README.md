# Credit after a decided bridge deposit vote, direct state layout (0x2c00e90)

- Component: action-dispatch; dependencies: none. Issues: #3924 #3927.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2256e4e141`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,256 bytes, 1,129 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c00e90` | 1,256 | main | `Credit after a decided bridge deposit vote, direct state layout (0x2c00e90)` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

`0x2c00e90` (1,256 bytes) is the third copy of the function whose timed and recording copies
(`0x54ee070`, `0x54ee690`) are rebuilt in [RE-010-node115-deposit-credit-apply](../RE-010-node115-deposit-credit-apply/README.md);
`harness/deposit` and `harness/events` are adapted from that packet. Callers: `0x283ce52`, `0x285ee20`, `0x2beee5b`.

**Observed in the node.** The function calls the bridge's finish step (`0x44d6680`, bridge at state `+0xba0`) and returns when it
gives false. It looks the user up in the user table of every DEX (rows of 0x510 bytes at `+0x7c8`, table at row `+0x60`) and then in
the table at `+0x3f0`. If no table has the user, it sets the byte at `+0x3e` of the user's row in the map at `+0x968` and calls
`0x2c01570`. It adds the amount to DEX 0 through `0x4472ea0` and, checked, to the total at row `+0x4a8`, and passes an event with the amount
divided by 1e6 to the log function `0x3fbb2a0`. The state offsets are those of the timed copy. The one difference in the source is the end:
the timed copy updates the user totals inline, this copy calls
`0x2a8a8e0(state, user, amount, None)`: the tag 0 is in `ecx`, so the callee adds amount/10,000 to both `+0x10` and `+0x18`, as the timed copy does inline.

**Inferred.** All type, field and function names; the variant list of the event (only its size, niche and drop code are known).
`release_pending`, `credit`, `accrue` and `finish_deposit` are stand-ins for the callees and say nothing about their bodies.

**Build devices.** The function stands in its own library crate with 2 codegen units (6 give the same body); the allocator is in the driver crate.
Symbols use the v0 scheme, so that the hash instances of the three maps have different names.
`company_a` to `company_f` are extra users: of the map helpers (a to d), of `accrue` with a present and an absent second amount (e; otherwise the
argument is folded away), and of a zero-size `Box` (f; without it the `handle_alloc_error` block comes after the overflow block).

The node hashes the user for both user tables with one function (`0x4717440`) and for the map at `+0x968` with a second one of the same length (`0x2b6e540`).
In the build all three instances are merged into one body with three names; the binding of each name follows the call site.

Stand-in types: `Error`, `EthEvent`, `Dex`, `State`, `Mark`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 8 different body; 8 equal body; 3 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<[u8; 20], deposit::SpotRow>>::hash::<[u8; 20]>` | `0x4717440` | action-dispatch RandomState / DefaultHasher address hash (RE-002-node115-indexmap-hash-calls-link) | different body: 403 bytes built, 363 in the node |
| `<indexmap::map::IndexMap<[u8; 20], deposit::UserRow>>::hash::<[u8; 20]>` | `0x4717440` | action-dispatch RandomState / DefaultHasher address hash (RE-002-node115-indexmap-hash-calls-link) | different body: 403 bytes built, 363 in the node |
| `<indexmap::map::IndexMap<deposit::Addr, deposit::Mark>>::hash::<deposit::Addr>` | `0x2b6e540` | indexmap (2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h01cd9dd91fb5 (RE-002-node115-indexmap-hash-calls-link) | different body: 403 bytes built, 363 in the node |
| `core::ptr::drop_in_place::<deposit::Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 2326 bytes built, 842 in the node |
| `deposit::release_pending` | `0x2c01570` | close out a user's spot balances, direct state layout (RE-004-node115-direct-spot-flows) | different body: 16 bytes built, 937 in the node |
| `deposit::credit` | `0x4472ea0` | Checked unsigned account credit and touched membership (RE-004-account-credits-115) | different body: 32 bytes built, 1018 in the node |
| `<deposit::State>::accrue` | `0x2a8a8e0` | volume::accrue (RE-004 i3908-b6 reconstruction; lead l1/src/qtys/impl_ntl.rs) (RE-004-i3908-b6-user-totals) | different body: 383 bytes built, 393 in the node |
| `<indexmap::map::core::entry::Entry<deposit::Addr, deposit::Mark>>::or_default` | `0x26f6bd0` | <indexmap::map::core::entry::Entry<[u8; 20], base::Fours>>::or_default [stand-in (RE-002-node115-indexmap-user-default) | different body: 467 bytes built, 1054 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:17:33`, `l1/src/qtys/mod.rs:834:1`, `l1/src/qtys/mod.rs:847:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-deposit-credit-direct/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-deposit-credit-direct/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
