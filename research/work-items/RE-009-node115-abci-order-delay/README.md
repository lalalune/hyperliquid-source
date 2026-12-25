# Delay of a one-order action

- Component: abci; dependencies: none. Issues: #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f42785e44c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (641 bytes, 605 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d29510` | 641 | main-u16 | `Preflight delay of a one-order action: zero only for a post-only limit order without the +0x50 flag (0x3d29510)` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

### What the function does

0x3d29510 (641 bytes, called through a slot by the preflight delay selector 0x36c3030) returns the delay of an action that carries one order. It puts the row (asset, order type) of the action into an empty `BTreeSet`, loads the `f64` at +0x28 of the second argument, and returns

* that value when the byte at +0x50 of the action is set;
* that value when any row of the set is something else than a limit order with the first time in force (value 0);
* `0.0` otherwise, so also for an empty set.

The set never holds more than one row here. The selector calls 0x37b9ba0 (batch modify) and 0x41d5c40 (order batch) for the other two action shapes, which suggests one shared rule over the set of an action's orders.

### Observed and inferred

Observed: the asset is the 32-bit word at +0x38 of the action, the order type the 16 bytes at +0x18 with its tag at +0x21 (2 = limit with the time in force at +0x18; other values = the second variant, whose payload is a word, a byte and the tag itself); rows of 24 bytes; the result tag 0x1a2 in a 16-bit word and the value at +8. The body tests the tag for 3 before the insertion: this is the end test of a one-row iterator, not an absent order type, because the row is loaded before the test. Inferred: all names, that time in force 0 is post-only, that the second variant is a trigger, and the meaning of the byte at +0x50. The unread bytes of the structures are padding here.

### What the source shape shows

* The row comes from a one-element iterator: `once(action).map(..)` or `extend([(asset, kind)])` give the body. An `Option<Kind>` in the action with `map` gives 641 bytes too, but loads the row after the test (36 of the instructions differ).
* The byte at +0x50 is read before the set is built.

### Build devices

16 codegen units (at 1 and 4 units the insertion and the clean-up are inlined differently), `#[inline(never)]` on the entry points, `u_rows` as an extra user of the owning set iterator, stand-in types. None of this is a claim about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 3 equal body; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::IntoIter<(u32, node115_abci_order_delay::delay::Kind), al` | `0x3909c40` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-order-delay/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-abci-order-delay/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
