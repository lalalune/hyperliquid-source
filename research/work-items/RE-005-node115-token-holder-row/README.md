# Row closure of the token holders scan (0x38daf80)

- Component: risk; dependencies: none. Issues: #3916 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `194fe596a4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (646 bytes, 631 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x38daf80` | 646 | main-u4 | `token_holder_row::scans::holders::{closure#1}` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units.

What the node code shows. The closure gets the user (20 bytes) and the 80-byte spot state of one user and answers `Option<(User, u64)>` (tag at +0, user at +8, amount at +0x20).

1. A user in the captured set (`BTreeSet<User>`, captured first) has no row.
2. If the captured token equals the captured optional native token, the amount is the staking reader 0x4221a90 on `chain + 0xf0` with the user by value. Otherwise it is the first word of the 24-byte balance of the token, found in the ring by 0x45584b0 or by a search in the tree, or 0.
3. The captured floor is subtracted, saturating at zero.
4. A zero rest and the address of twenty 0xff bytes have no row.

Observed: offsets, sizes, constants, call targets and the order of the tests. Inferred: all names, that the scan is a rayon `filter_map` over an indexmap, and the source form.

The source form that decides the body: the map lookup takes the key by reference, and the key is a local of the method that reads the total. Its stack slot then lives until the total is known, LLVM does not send the missing balance (0) past the subtraction, and every arm loads its own value. With a lookup that takes the key by value the body is 17 bytes shorter.

Build devices: the staking reader is a stand-in with the same signature, `#[inline(never)]`; one extra push of the row type in the lower crate; unit count.

Owner: risk. The only call chain is 0x3bfb650 (at 0x3bfbb70) -> 0x3d9ce70 (at 0x3d9cf05) -> 0x3ec09f0 (at 0x3ec0a9e) -> 0x38daf80. 0x3bfb650 refers to the texts "existing token missing max supply", "SpotClearinghouse" and "unable to distribute genesis tokens to users", builds the captured values and hands the rows to 0x3bfd3c0, which is registered as risk. The captured floor is the dust limit computed there: 1e-6 of the supply of the existing token. The packet RE-007-node115-spot-clearinghouse-accounting (part holder-weights) decodes the same chain. The packet folder keeps its RE-005 name because other records refer to it; an earlier version registered the function as action-wire, which rested only on an ownership lead.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 1 equal body; 1 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `ledger::Staking::delegated_wei` | `0x4221a90` | staking delegated_wei complete function (RE-008-i3928-staking-bound-relocations-115) | different body: 88 bytes built, 523 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-token-holder-row/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-token-holder-row/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
