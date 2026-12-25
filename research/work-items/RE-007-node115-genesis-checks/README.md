# Check of a change to a token's genesis balances or blacklist (0x3bfa400)

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `0cfa2a4a9f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,039 bytes, 1,000 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3bfa400` | 1,039 | main-u3 | `<genesis_checks::Spot>::check_genesis_update` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

One function of the risk module, 1,039 bytes. The state row is the genesis row of RE-007-node115-genesis-total (0x3bf9d10): map at +0x4f0 of the state, balances by user at +0,
balances by token at +0x20. This function reads the field that was open there: a `BTreeSet` of 20-byte keys at +0x40.

Observed in the bytes, in this order:

- With a list of blacklist changes: more than 1,000 rows give the text "blacklist users to update exceeds 1000"; any row in one of the two balance lists gives "cannot update
  blacklist users when either user_and_wei or existing_token_and_wei is non-empty".
- Without it: the set of the token is cloned (empty when the token has no genesis), and the first row of the user list whose 20-byte key is in the set gives "cannot update token genesis
  balance for blacklisted user(s), ..".
- A refusal has the two-byte tag 0xee, the text pointer at +8 and its length at +0x10; success is the tag 0x1a2. Rows of the user list are 0x30 bytes with the key at +0.

The key is copied to the stack before the lookup, and the missing row is a `match`, not `map(..).unwrap_or_default()`: with either change the body differs. Inferred: all names, the
types of the parts that are not read (rest of the rows, rows of the token list and of the change list), and the numbering of the other error variants.

Build devices: 3 codegen units; the function is `#[inline(never)]` and taken by address; `L1Map::keep` takes the address of the ring search; `last` is a second user of the set's owning
iterator, so that `dying_next` stays a call while the drop of the set is inlined; stand-in types for the state and the rows reproduce sizes and offsets only.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 2 equal body; 1 different body; 1 same length; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `genesis_checks::l1_map::find::<u64, genesis_checks::Genesis>` | `0x4555b00` | alloc collection VecDeque::binary_search_by emitted for L1 map (RE-001-node115-foundation-map-search) | different body: 5 bytes built, 311 in the node |
| `<alloc::collections::btree::map::IntoIter<genesis_checks::Address, alloc::collections::btr` | `0x39094e0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-genesis-checks/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-genesis-checks/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
