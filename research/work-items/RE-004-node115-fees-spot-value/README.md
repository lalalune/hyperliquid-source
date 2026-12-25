# RE-004 #3913 #3916: Total value of a user's spot balances (0x3bf4cb0)

- Component: risk; dependencies: none. Issues: #3913, #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `fb9b2c9fbc`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (751 bytes, 692 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3bf4cb0` | 751 | main | `Total value of a user's spot balances with the per-token cap` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`0x3bf4cb0` (751 bytes) adds up the value of all spot balances of one user. The fees inventory lists it, and its only first-party Location outside the quantity
crate is `l1/src/spot_meta.rs`; it is a method of the spot clearinghouse, so it is filed under risk. An earlier packet (RE-007-node115-risk-spot-value-fold)
described the same behavior and had a partial rebuild of 764 bytes; this one is equal.

Observed in the node code

- Arguments: RDI = spot clearinghouse, RSI = address, RDX = price context, passed on unread. The result is the sum in RAX.
- User lookup: IndexMap::get (0x4716cc0) on the map at +0x370. A missing user reads the lazily built default state 0x64fd958 (0x50 bytes, Once at +0x50).
- The balances are the ring-or-tree map at the start of the state: rows of 32 bytes, key at +0, first value word = total. The tree iterator's `next` is the function
  0x37c4880, the ring is walked inline.
- Token 0 counts amount / 100. For another token the price comes from 0x3bf61d0(clearinghouse, token, context); no price counts 0. The value is
  0x434f790(amount, token, price, false, clearinghouse+0x10), an optional number, none counts 0.
- Values above 10^16 are cut to 10^16, except for token 1 and for a token whose name is "HYPE". The token row is read with a bounds check
  (rows of 0x158 bytes at +0x30, name at +0x38, panic Location spot_meta.rs:119:33).
- The sum is checked; a carry is reported through 0x4524e40 with kind 0 and Location l1/src/qtys/mod.rs:833:1, then the sum saturates.
- The per-token part is the body of 0x3bfa270, which RE-004-node115-stream-e1-fees-book-logic-wave2-byte-matches matched as a function of its own.

What the source had to say for equal bytes

- Lookup, iteration, mapping and sum are one expression (`.iter().map(..).sum()`). As a `for` loop over a named state, the storage of the iterator starts after
  the lazy initialization, and the compiler lets it share a stack slot with the arguments of that call; the node keeps them apart.
- The map iterator is a plain enum of the two row iterators inside one wrapper, and its `next` splits the ring row with `rows.next().map(|(key, value)| (key, value))`.
  With an iterator adapter for the split, one `lea` of the value address is missing on the path of an exhausted ring.

Inferred: all names, and that the third argument is a price context. The user state and the clearinghouse are layouts with filler fields.

Build devices, found by a random search over optional parts and unit counts; they say nothing about the node's own calls: 4 codegen units, two filler functions
(module `filler`), four extra users of the balance map and the user map (module `other`), `#[inline(never)]` on the function, and a second crate for the callees that the
node reaches through its global offset table.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 9 referenced symbols: 4 different body; 3 equal body; 2 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::Iter<usize, fees_spot_value::state::Balance> as core::ite` | `0x37c4880` | alloc (rustc-1.95.0-sysroot) _ZN108_$LT$alloc..collections..btree..map..Iter$LT$ (RE-002-i3929-sysroot-peer-relocations) | different body: 500 bytes built, 532 in the node |
| `outside::token_price` | `0x3bf61d0` | Spot clearinghouse direct or two-leg price selection (RE-007-risk-spotprice-115) | different body: 70 bytes built, 836 in the node |
| `outside::token_value` | `0x434f790` | ClaimRewards wide spot account value conversion (RE-010-node115-claim-settlement) | different body: 61 bytes built, 369 in the node |
| `outside::overflow` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/mod.rs:833:1`, `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-spot-value/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-spot-value/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
