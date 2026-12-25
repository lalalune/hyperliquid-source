# Check of the builder fee shares of an order: 0x59352a0, 0x5935530 and 0x2d44b30

- Component: action-wire; dependencies: none. Issues: #3912, #3924.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2cffa5839c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (2,244 bytes, 2,139 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2d44b30` | 954 | inl | `builder_share_check::builder::check_shares` |
| `0x59352a0` | 645 | main | `builder_share_check::builder::check_shares` |
| `0x5935530` | 645 | main | `builder_share_check::builder::check_shares` |

Builds: `main` is `harness/Cargo.toml`, 4 units, flags `['--cfg=ue', '--cfg=uf', '--cfg=ui', '--cfg=ur', '--cfg=us', '--cfg=ut', '--cfg=wbld', '--cfg=werr', '--cfg=wmap', '--cfg=wopt', '--cfg=wset', '--cfg=wusr']`; `inl` is `harness/Cargo.toml`, 3 units, flags `['--cfg=ue', '--cfg=uf', '--cfg=ui', '--cfg=ur', '--cfg=us', '--cfg=ut', '--cfg=wopt', '--cfg=wusr']`.

The three functions check the list of further builders of one order. They continue the reading of RE-010-node115-exchange-builder-fees, which found the rules and the callers 0x2d417c0, 0x59308b0 and 0x59316a0. Callers of the three functions: 0x2d44b30 from 0x2d40ae0 and 0x2d417c0; 0x59352a0 from 0x59316a0 and 0x5932490; 0x5935530 from 0x59308b0 and 0x592fd30.

Observed in the node code:

- Arguments: result pointer, the 20-byte address of the first builder (by value), pointer and length of the rows, the exchange. A row is 32 bytes: u64 share at +0, 20-byte address at +8.
- No rows: success (tag 0x1a2). More than 5 rows: error 0x13d.
- A `BTreeSet` of addresses starts with the first builder. For every row: share 0, overflow of the running sum or a sum above 100,000 gives 0x13e; an address that is already in the set gives 0x13f; an address that the exchange does not know (0x55ff610, 0x55ff7c0, 0x2c6eb00) gives 0x140.
- The error for the overflow is built before the addition is tested and dropped when the sum is good (call of the error drop glue 0x5951270 or 0x2df6730). This is `checked_add(..).ok_or(Error)?`. On overflow the code also copies 8 bytes of the temporary that hold no data.
- 0x59352a0 and 0x5935530 are the same instructions with different lookups (two layouts of the exchange). 0x2d44b30 is the same source in another crate, where the set insertion is inlined.

Inferred: the names `check_shares`, `BuilderShare`, `knows_user`. `errm` is the numbered error model of RE-010-node115-exchange-backstop-orders (112 bytes, 418 variants).

Build devices, not a claim about the node: `more.rs` holds further users of the set and the error drop so that these helpers stay functions, `fill!` gives modules weight in the partition into codegen units, and the two builds use 4 and 3 units. `knows_user` is a stand-in body.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 7 different body; 4 equal body; 1 same length; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<errm::Error>` | `0x2df6730` | exact copy of node115-info-error-cleanup-29ec3c0; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 796 bytes built, 488 in the node |
| `core::ptr::drop_in_place::<errm::Error>` | `0x5951270` | ABCI action check result cleanup, inlined inner dispatch (RE-009-abci-check-drop) | different body: 823 bytes built, 815 in the node |
| `<builder_share_check::users::Exchange>::knows_user` | `0x2c6eb00` | Exchange user lookup: true when any clearinghouse user map or the spot user map  (RE-008-i3928-exchange-user-known-115) | different body: 34 bytes built, 423 in the node |
| `<builder_share_check::users::Exchange>::knows_user` | `0x55ff610` | Exchange user lookup: true when any clearinghouse user map or the spot user map  (RE-008-i3928-exchange-user-known-115) | different body: 34 bytes built, 423 in the node |
| `<builder_share_check::users::Exchange>::knows_user` | `0x55ff7c0` | Exchange user lookup: true when any clearinghouse user map or the spot user map  (RE-008-i3928-exchange-user-known-115) | different body: 34 bytes built, 423 in the node |
| `<alloc::collections::btree::map::entry::VacantEntry<builder_share_check::users::User, allo` | `0x26dc590` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree3map5entry28VacantEntry (RE-002-node115-hashbrown-collections-edit-link) | different body: 2635 bytes built, 277 in the node |
| `<alloc::collections::btree::map::IntoIter<builder_share_check::users::User, alloc::collect` | `0x2447f90` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 922 bytes built, 938 in the node |
| `<alloc::collections::btree::map::IntoIter<builder_share_check::users::User, alloc::collect` | `0x51dc470` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-builder-share-check/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-builder-share-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
