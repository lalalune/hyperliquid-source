# Rewrite of the pending book events of a modified spot order, three copies

- Component: orderbook; dependencies: none. Issues: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1d688fd106`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,905 bytes, 1,825 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2415580` | 635 | main-u3 | `node115_order_modify_events::modify::rewrite_events::<node115_order_modify_events::state::ShortState>` |
| `0x5938ac0` | 635 | main-u3 | `node115_order_modify_events::modify::rewrite_events::<node115_order_modify_events::state::LongState>` |
| `0x5938d40` | 635 | main-u3 | `node115_order_modify_events::modify::rewrite_events::<node115_order_modify_events::state::ShortState>` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

**What the function does** (offsets from the code of 0x5938ac0; the other two copies differ only in the place of the
spot books and in the callee addresses).

`fn(events: &mut Vec<Event>, record)`, the record of 0x58 bytes is passed by pointer:

| Record offset | Content | Use |
| --- | --- | --- |
| +0x00 | `Option<u64>` | order ID of the replacing order; when absent the ID at +0x30 is used |
| +0x10 | pointer to a 0x48-byte order | cloned into the argument of the description call |
| +0x18 | pointer to the exchange state | spot books, block time (+0x60), spot metadata (+0x90) |
| +0x20 | 16 bytes | only forwarded by reference |
| +0x30 | `u64` | ID of the replaced order |
| +0x38 | `f64` | only forwarded by reference (the caller 0x2c22790 obtains it from 0x269d6a0) |
| +0x40 | 20 bytes | account |

1. `oid = new_oid.unwrap_or(old_oid)`.
2. `books[order.asset]`: stride 0x120, bounds check with the panic location `l1/src/books.rs:14:16`. The vector is at
   state +0x4648 in 0x5938ac0 and at +0x3ad8 in 0x2415580 and 0x5938d40.
3. A 0xc8-byte argument record: the cloned order at +0, an empty vector at +0x48, an absent optional value at +0x60 (niche word
   `1 << 63`), `&state.spot_meta` at +0x98, `oid` at +0xa0, the 12-byte block time at +0xa8, the account at +0xb4.
   0x23da5f0 (first copy) or 0x58e9e20 (the other two) returns the 0xa8-byte description from it.
4. `Vec::retain` over the 0x2c8-byte events (0x23171a0 or 0x5b2bc20, registered before). The closure captures eight references in this
   order: the side, the 16 bytes, the state, the old ID, `oid`, the description, the `f64`, the optional new ID.
5. The description is dropped (0x2437740 or 0x5953470), also when `retain` unwinds.

The order record, from the clone: optional size +0x00, order type +0x10 (time in force at +0x10 with tag 2 at +0x19, or trigger
price +0x10, market flag +0x18 and trigger kind +0x19), limit price +0x20, asset +0x28, side +0x30, reduce-only +0x31, optional 16-byte
client ID +0x32.

**Observed**: all offsets, sizes, the order of loads and stores, the call targets and the panic location. **Inferred**: every name, that the
operation is the spot arm of `modify` (the caller 0x2c22790 is described so in RE-006-i3915-spot-modify-whole-call; 0x55581e0 calls the
copy 0x5938ac0) and the meaning of the 16 forwarded bytes and of the `f64`, which this function never reads.

**What the source shape shows.** The clone of the order type keeps its branch (tag 2 copies the padding bytes too, the other tags
do not), and so does the clone of the optional client ID. With concrete plain field types rustc 1.95 folds both into copies; with a
unit marker (`PhantomData`) on prices and sizes and an order that is generic over its asset type, it does not. The reference to
the spot metadata is taken before the book lookup, the block time is read after the clone. Field declaration order in the
argument record is time, order, account, metadata, ID, optional value, vector; rustc moves the fields with the largest niches forward.

**Build devices**: three codegen units; `#[inline(never)]` on the function, on the description call and on the closure body;
the description call, the closure body, the event payload and the optional trigger value are stand-ins with the observed size and
drop shape; a trait gives the two state layouts one source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 5 different body; 4 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::vec::Vec<node115_order_modify_events::modify::Event>>::retain::<node115_order_modi` | `0x23171a0` | Vec<Event712>::retain CGU 1 (orderbook #3915, (RE-006-i3915-orderbook-vec-retain-wave2) | different body: 454 bytes built, 265 in the node |
| `<alloc::vec::Vec<node115_order_modify_events::modify::Event>>::retain::<node115_order_modi` | `0x5b2bc20` | Vec<Event712>::retain CGU 2 (orderbook #3915, (RE-006-i3915-orderbook-vec-retain-wave2) | different body: 454 bytes built, 265 in the node |
| `<alloc::vec::Vec<node115_order_modify_events::modify::Event>>::retain::<node115_order_modi` | `0x5b2bc20` | Vec<Event712>::retain CGU 2 (orderbook #3915, (RE-006-i3915-orderbook-vec-retain-wave2) | different body: 454 bytes built, 265 in the node |
| `node115_order_modify_events::render::render` | `0x23da5f0` | nothing | different body: 395 bytes built, 2524 in the node |
| `node115_order_modify_events::render::render` | `0x58e9e20` | nothing | different body: 395 bytes built, 2729 in the node |

Panic locations in first-party files: the node names `l1/src/books.rs:14:16`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-order-modify-events/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-order-modify-events/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
